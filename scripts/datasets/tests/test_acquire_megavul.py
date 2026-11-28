"""Regression checks for filtering and family-disjoint corpus acquisition."""

import json
import runpy
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

MODULE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "acquire_megavul.py"))
RESULT_FILES = ("records.jsonl", "manifest.json", "provenance.jsonl", "summary.json")


def candidates():
    sources = {"repositories": {}, "commits": {}}
    rows = []
    repositories = ["xm-online/a", "xm-online/b", *[f"owner{n}/project" for n in range(6)]]
    for index, repository in enumerate(repositories):
        sources["repositories"][repository] = {"repository": repository, "spdx_id": "MIT"}
        sources["commits"][f"{repository}@abc"] = {"sha": "a" * 40, "parents": ["b" * 40]}
        for label in (0, 1):
            rows.append(
                {
                    "cwe_ids": ["CWE-89"],
                    "repo_name": repository,
                    "input": f"int function{index}_{label}() {{ return {index + label}; }}",
                    "file_path": "src/main/java/Example.java",
                    "commit_hash": "abc",
                    "is_vulnerable": label,
                    "cve_id": "CVE-2020-12345",
                    "func_name": "function",
                }
            )
    return rows, sources


def test_families_and_repositories_cannot_cross_splits():
    rows, sources = candidates()
    records, provenance, excluded = MODULE["records_from_rows"](rows, sources)
    assert not excluded
    assert len(records) == 16 and len(provenance) == 16
    family_splits = {
        row["split"] for row in records if row["repository_id"].startswith("xm-online/")
    }
    assert len(family_splits) == 1
    assert all(len(item["commit"]) == 40 for item in provenance)
    for split in ("train", "validation", "test"):
        assert {record["label"] for record in records if record["split"] == split} == {0, 1}


def test_duplicate_and_test_code_are_excluded():
    rows, sources = candidates()
    rows.append(dict(rows[0], input=rows[0]["input"].replace(" ", "\n")))
    rows.append(dict(rows[0], file_path="src/test/java/Example.java"))
    rows.append(dict(rows[0], repo_name="unknown/repository"))
    records, _, excluded = MODULE["records_from_rows"](rows, sources)
    assert len(records) == 16
    assert excluded["whitespace_equivalent_duplicate"] == 1
    assert excluded["test_code"] == 1
    assert excluded["repository_license_or_identity_unresolved"] == 1


def test_conflicting_labels_are_removed_from_both_classes():
    rows, sources = candidates()
    rows.append(dict(rows[0], is_vulnerable=1))
    records, _, excluded = MODULE["records_from_rows"](rows, sources)
    assert len(records) == 15
    assert excluded["conflicting_duplicate_labels"] == 2


@pytest.mark.parametrize("unverified_first", (False, True))
def test_unverified_duplicate_cannot_suppress_verified_record(unverified_first):
    rows, sources = candidates()
    verified = rows[0]
    unverified = dict(
        verified, commit_hash="unverified", input=verified["input"].replace(" ", "\n")
    )
    rows.insert(0 if unverified_first else len(rows), unverified)
    records, provenance, _ = MODULE["records_from_rows"](rows, sources)
    assert len(records) == len(provenance) == 16
    assert any(record["code"] == verified["input"] for record in records)
    assert all(item["dataset_commit"] == "abc" for item in provenance)


@pytest.mark.parametrize("filename", RESULT_FILES)
@pytest.mark.parametrize("kind", ("file", "symlink", "dangling_symlink", "hardlink"))
def test_existing_results_rejected_before_acquisition(tmp_path, monkeypatch, filename, kind):
    output = tmp_path / "output"
    output.mkdir()
    target = tmp_path / "original"
    if kind != "dangling_symlink":
        target.write_bytes(b"original result")
    result = output / filename
    if "symlink" in kind:
        result.symlink_to(target)
    elif kind == "hardlink":
        result.hardlink_to(target)
    else:
        result.write_bytes(b"original result")
    monkeypatch.setattr(sys, "argv", ["acquire_megavul.py", "--output", str(output)])
    monkeypatch.setitem(
        MODULE["main"].__globals__, "acquire", lambda *_: pytest.fail("acquisition started")
    )
    # Rejection must not require the optional parquet dependency.
    monkeypatch.setitem(sys.modules, "pyarrow", None)
    with pytest.raises(FileExistsError):
        MODULE["main"]()
    if kind == "dangling_symlink":
        assert result.is_symlink() and not target.exists()
    else:
        assert result.read_bytes() == target.read_bytes() == b"original result"
    assert {path.name for path in output.iterdir()} == {filename}


@pytest.fixture
def local_acquisition(tmp_path, monkeypatch):
    rows, sources = candidates()
    parquet = ModuleType("pyarrow.parquet")
    parquet.read_table = lambda path: SimpleNamespace(
        to_pylist=lambda: rows if path.stem == "train" else []
    )
    pyarrow = ModuleType("pyarrow")
    pyarrow.parquet = parquet
    monkeypatch.setitem(sys.modules, "pyarrow", pyarrow)
    monkeypatch.setitem(sys.modules, "pyarrow.parquet", parquet)
    (tmp_path / "megavul-java-sources.json").write_text(json.dumps(sources))
    monkeypatch.setitem(
        MODULE["main"].__globals__, "__file__", str(tmp_path / "acquire_megavul.py")
    )
    monkeypatch.setitem(
        MODULE["main"].__globals__, "acquire", lambda cache, split: cache / f"{split}.parquet"
    )


@pytest.mark.parametrize("reuse_cache", (False, True))
def test_fresh_results_allow_source_cache_reuse(
    tmp_path, monkeypatch, local_acquisition, reuse_cache
):
    output = tmp_path / "output"
    cached_source = output / "source-cache" / "train.parquet"
    if reuse_cache:
        cached_source.parent.mkdir(parents=True)
        cached_source.write_bytes(b"cached source")
    monkeypatch.setattr(sys, "argv", ["acquire_megavul.py", "--output", str(output)])
    MODULE["main"]()
    assert all((output / filename).is_file() for filename in RESULT_FILES)
    assert json.loads((output / "manifest.json").read_text())["record_count"] == 16
    if reuse_cache:
        assert cached_source.read_bytes() == b"cached source"


@pytest.mark.parametrize("filename", RESULT_FILES)
def test_result_created_during_acquisition_is_not_clobbered(
    tmp_path, monkeypatch, local_acquisition, filename
):
    output = tmp_path / "output"
    original = MODULE["records_from_rows"]

    def create_competing_result(rows, sources):
        (output / filename).write_bytes(b"concurrent result")
        return original(rows, sources)

    monkeypatch.setitem(MODULE["main"].__globals__, "records_from_rows", create_competing_result)
    monkeypatch.setattr(sys, "argv", ["acquire_megavul.py", "--output", str(output)])
    with pytest.raises(FileExistsError):
        MODULE["main"]()
    assert (output / filename).read_bytes() == b"concurrent result"
