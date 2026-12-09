"""Offline regressions for the candidate Flask evaluation harness."""

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from flowrune.models import Diagnostic, ScanResult
from flowrune.scanner import scan_snippet
from pydantic import ValidationError

from scripts.datasets import flask_python_eval as evaluation

SQL = (
    "import sqlite3\n"
    "from flask import request\n"
    'db = sqlite3.connect(":memory:")\n'
    "name = input()\n"
    'db.execute("SELECT " + name)\n'
)
LICENSE = b"MIT license fixture\n"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def case_dict(identifier: str = "case-a", **changes: Any) -> dict[str, Any]:
    case: dict[str, Any] = {
        "id": identifier,
        "repository": "owner/project",
        "revision": "a" * 40,
        "path": "app/views.py",
        "sha256": digest(SQL.encode()),
        "license": {"spdx": "MIT", "path": "LICENSE", "sha256": digest(LICENSE)},
        "cwe": "CWE-89",
        "label": "vulnerable",
        "source_lines": [4, 4],
        "sink_lines": [5, 5],
        "rationale": "Manually inspect the annotated flow.",
        "references": ["https://example.org/review"],
        "tags": ["flask", "sqlite"],
        "review": {"status": "approved", "reviewer": "Human", "reviewed_on": "2026-12-10"},
    }
    case.update(changes)
    return case


def manifest(*cases: dict[str, Any]) -> evaluation.Manifest:
    return evaluation.Manifest.model_validate(
        {
            "schema_version": 1,
            "dataset_id": "flask-candidates",
            "cohort": "development",
            "cases": list(cases) or [case_dict()],
        }
    )


def run(
    cases: list[dict[str, Any]], results: list[ScanResult], monkeypatch: pytest.MonkeyPatch
) -> tuple[dict[str, Any], int]:
    iterator = iter(results)
    monkeypatch.setattr(evaluation, "scan_snippet", lambda code, language: next(iterator))
    return evaluation.evaluate(
        manifest(*cases), {case["id"]: SQL for case in cases}, scanner_revision="b" * 40
    )


def test_nonzero_issue_metrics_and_stopping(monkeypatch: pytest.MonkeyPatch) -> None:
    hit = scan_snippet(SQL, language="python")
    assert len(hit.findings) == 1
    hit.findings.append(hit.findings[0].model_copy(deep=True))
    hit.diagnostics.extend(
        [
            Diagnostic(code="UNSUPPORTED_FLOW", message="stop"),
            Diagnostic(code="UNSUPPORTED_FLOW", message="stop again"),
        ]
    )
    unsupported = scan_snippet("if unknown:\n    pass\n", language="python")
    safe = scan_snippet("pass\n", language="python")
    cases = [
        case_dict("tp"),
        case_dict("fp", label="safe", source_lines=None),
        case_dict("fn"),
        case_dict("tn", label="safe", source_lines=None),
    ]
    report, status = run(cases, [hit, hit, unsupported, safe], monkeypatch)
    assert status == 0
    assert report["overall"]["confusion_matrix"] == {
        "true_positive": 1,
        "false_positive": 1,
        "false_negative": 1,
        "true_negative": 1,
    }
    assert report["overall"]["precision"] == 0.5
    assert report["overall"]["recall"] == 0.5
    assert report["by_cwe"]["CWE-89"] == report["overall"]
    assert report["analysis"]["stop_rate"] == 0.75
    assert report["analysis"]["cases_by_diagnostic_code"]["UNSUPPORTED_FLOW"] == 3
    assert report["cases"][0]["matched_findings"] == 2
    assert report["cases"][0]["duplicate_matches"] == 1
    assert report["cases"][3]["stopped_early"] is False
    assert report["promotion_eligible"] is False


@pytest.mark.parametrize("change", ["cwe", "source", "sink", "path", "trace"])
def test_wrong_evidence_is_not_a_true_positive(
    change: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = scan_snippet(SQL, language="python")
    finding = result.findings[0]
    if change == "cwe":
        finding.cwe = ["CWE-22"]
    elif change == "source":
        finding.evidence.source.start_line = 3
        finding.evidence.source.end_line = 3
    elif change == "sink":
        finding.location.start_line = 6
        finding.location.end_line = 6
    elif change == "path":
        finding.evidence.source.path = "other.py"
    else:
        finding.evidence.flow[-1].location = finding.location.model_copy(update={"start_line": 99})
    report, _ = run([case_dict()], [result], monkeypatch)
    assert report["overall"]["confusion_matrix"]["true_positive"] == 0
    assert report["overall"]["confusion_matrix"]["false_negative"] == 1
    if change in {"source", "path", "trace"}:
        assert report["cases"][0]["invalid_evidence"] == 1
        assert report["overall"]["confusion_matrix"]["false_positive"] == 1
    if change == "sink":
        assert report["cases"][0]["unadjudicated_findings"] == 1


def test_failed_cases_remain_in_recall_not_true_negatives(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    failure = scan_snippet("def broken(:\n", language="python")
    report, status = run(
        [case_dict("positive"), case_dict("negative", label="safe", source_lines=None)],
        [failure, failure],
        monkeypatch,
    )
    assert status == 2
    assert report["overall"]["confusion_matrix"] == {
        "true_positive": 0,
        "false_positive": 0,
        "false_negative": 1,
        "true_negative": 0,
    }
    assert report["overall"]["precision"] is None
    assert report["overall"]["recall"] == 0
    assert report["analysis"]["failed_scan_rate"] == 1
    assert report["analysis"]["stop_rate"] == 0


def test_pending_reviews_require_explicit_exploratory_opt_in() -> None:
    data = manifest(case_dict(review={"status": "pending", "reviewer": None, "reviewed_on": None}))
    with pytest.raises(ValueError, match="pending"):
        evaluation.evaluate(data, {"case-a": SQL})
    report, status = evaluation.evaluate(data, {"case-a": SQL}, allow_unreviewed=True)
    assert status == 0
    assert report["pending_review_ids"] == ["case-a"]
    assert report["evaluation_mode"] == "exploratory_unreviewed"
    assert report["promotion_eligible"] is False


def test_real_manifest_records_confirmed_review_without_implicit_fetch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = evaluation.load_manifest()
    assert len(data.cases) == 5
    assert {case.cwe for case in data.cases} == {"CWE-89", "CWE-22"}
    assert all(
        case.review.model_dump()
        == {"status": "approved", "reviewer": "Ronak-IIITD", "reviewed_on": "2026-12-10"}
        for case in data.cases
    )
    mock_http(monkeypatch, [])
    with pytest.raises(FileNotFoundError):
        evaluation.load_sources(data, tmp_path)


def test_supported_flask_flow_is_scanned_in_full() -> None:
    source = (
        "from flask import request\n"
        "import sqlite3\n"
        "def lookup():\n"
        '    db = sqlite3.connect(":memory:")\n'
        '    name = request.args["name"]\n'
        '    db.execute("SELECT " + name)\n'
    )
    data = manifest(case_dict(source_lines=[5, 5], sink_lines=[6, 6]))
    report, status = evaluation.evaluate(data, {"case-a": source})
    assert status == 0
    assert report["overall"]["confusion_matrix"]["true_positive"] == 1
    assert report["analysis"]["stop_rate"] == 0
    assert report["cases"][0]["findings"][0]["source"]["start_line"] == 5
    assert report["cases"][0]["findings"][0]["sink"]["start_line"] == 6
    assert report["by_repository"]["owner/project"] == report["overall"]


def test_real_ambiguous_scope_stops_before_the_annotated_sink() -> None:
    source = "from helpers import *\n" + SQL
    data = manifest(case_dict(source_lines=[5, 5], sink_lines=[6, 6]))
    report, status = evaluation.evaluate(data, {"case-a": source})
    assert status == 0
    assert report["cases"][0]["diagnostics"] == [{"code": "UNRESOLVED_BINDING", "line": 1}]
    assert report["cases"][0]["raw_finding_count"] == 0
    assert report["analysis"]["stop_rate"] == 1
    assert report["overall"]["confusion_matrix"]["false_negative"] == 1


def test_real_finding_before_later_stop_still_counts() -> None:
    report, status = evaluation.evaluate(manifest(), {"case-a": SQL + "if unknown:\n    pass\n"})
    assert status == 0
    assert report["overall"]["recall"] == 1
    assert report["cases"][0]["matched_findings"] == 1
    assert report["cases"][0]["stopped_early"] is True
    assert report["cases"][0]["diagnostics"] == [{"code": "UNSUPPORTED_FLOW", "line": 6}]


def test_cwe_groups_have_separate_end_to_end_denominators(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cases = [case_dict("sql"), case_dict("path", cwe="CWE-22")]
    hit = scan_snippet(SQL, language="python")
    report, status = run(cases, [hit, hit], monkeypatch)
    assert status == 0
    assert report["by_cwe"]["CWE-89"]["recall"] == 1
    assert report["by_cwe"]["CWE-22"]["recall"] == 0
    assert report["by_cwe"]["CWE-22"]["precision"] is None
    assert report["overall"]["recall"] == 0.5


@pytest.mark.parametrize("code", sorted(evaluation.STOP_CODES))
def test_explicit_stopping_diagnostics_include_line(
    code: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = scan_snippet(SQL, language="python")
    result.diagnostics.append(
        Diagnostic(code=code, message="No code text", location=result.findings[0].location)
    )
    report, _ = run([case_dict()], [result], monkeypatch)
    assert report["cases"][0]["diagnostics"] == [{"code": code, "line": 5}]
    assert report["analysis"]["stop_rate"] == 1
    assert report["overall"]["recall"] == 1


def test_unexpected_scanner_exception_is_a_failed_false_negative(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(code: str, language: str) -> ScanResult:
        raise RuntimeError("private source must not be printed")

    monkeypatch.setattr(evaluation, "scan_snippet", fail)
    report, status = evaluation.evaluate(manifest(), {"case-a": SQL})
    assert status == 2
    assert report["overall"]["recall"] == 0
    assert report["cases"][0]["diagnostics"] == [{"code": "EVALUATION_SCAN_ERROR", "line": None}]
    assert "private source" not in json.dumps(report)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("id", "../escape"),
        ("repository", "owner/repo/extra"),
        ("repository", "owner/repo?query"),
        ("revision", "a" * 39),
        ("revision", "A" * 40),
        ("path", "../app.py"),
        ("path", "/app.py"),
        ("path", "app\\x.py"),
        ("path", "app//x.py"),
        ("path", "app.py?raw=1"),
        ("path", "app.txt"),
        ("sha256", "g" * 64),
        ("source_lines", None),
        ("source_lines", [4, 3]),
        ("sink_lines", [0, 1]),
        ("sink_lines", [True, 5]),
        ("sink_lines", [5]),
        ("review", {"status": "approved", "reviewer": " ", "reviewed_on": "2026-12-10"}),
        ("review", {"status": "approved", "reviewer": "Human", "reviewed_on": None}),
        ("review", {"status": "approved", "reviewer": "Human", "reviewed_on": "2026-02-30"}),
        ("license", {"spdx": "MIT", "path": "../LICENSE", "sha256": "a" * 64}),
        ("license", {"spdx": "MIT", "path": "LICENSE", "sha256": "x" * 64}),
        ("unexpected", True),
    ],
)
def test_manifest_validation(field: str, value: object) -> None:
    case = case_dict()
    case[field] = value
    with pytest.raises(ValidationError):
        manifest(case)


def test_duplicate_ids_and_extra_manifest_fields_rejected() -> None:
    with pytest.raises(ValidationError):
        manifest(case_dict(), case_dict())
    data = manifest().model_dump()
    data["extra"] = 1
    with pytest.raises(ValidationError):
        evaluation.Manifest.model_validate(data)


def write_sources(root: Path, source: str = SQL) -> None:
    (root / "case-a.py").write_bytes(source.encode())
    (root / "case-a.LICENSE").write_bytes(LICENSE)


@pytest.mark.parametrize("filename", ["case-a.py", "case-a.LICENSE"])
@pytest.mark.parametrize("problem", ["missing", "corrupt", "symlink", "large", "fifo"])
def test_source_and_license_validation(tmp_path: Path, filename: str, problem: str) -> None:
    write_sources(tmp_path)
    path = tmp_path / filename
    path.unlink()
    if problem == "corrupt":
        path.write_bytes(b"corrupted")
    elif problem == "symlink":
        path.symlink_to(tmp_path / ("case-a.LICENSE" if filename.endswith(".py") else "case-a.py"))
    elif problem == "large":
        path.write_bytes(b"x" * (evaluation.MAX_FILE_BYTES + 1))
    elif problem == "fifo":
        import os

        os.mkfifo(path)
    with pytest.raises((OSError, ValueError)):
        evaluation.load_sources(manifest(), tmp_path)


class FakeSocket:
    def settimeout(self, timeout: float) -> None:
        assert 0 < timeout <= 30


class FakeResponse:
    def __init__(self, data: bytes, status: int = 200) -> None:
        self.data = data
        self.status = status

    def read1(self, size: int) -> bytes:
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk

    def close(self) -> None:
        pass


def mock_http(monkeypatch: pytest.MonkeyPatch, responses: list[FakeResponse]) -> list[str]:
    requests: list[str] = []

    class Connection:
        def __init__(self, host: str, *, timeout: float) -> None:
            assert host == "raw.githubusercontent.com"
            assert 0 < timeout <= 30
            self.sock = FakeSocket()

        def connect(self) -> None:
            pass

        def request(self, method: str, path: str) -> None:
            assert method == "GET"
            requests.append(path)

        def getresponse(self) -> FakeResponse:
            return responses.pop(0)

        def close(self) -> None:
            pass

    monkeypatch.setattr("http.client.HTTPSConnection", Connection)
    return requests


@pytest.mark.parametrize("license_failure", [False, True])
@pytest.mark.parametrize(
    "response",
    [FakeResponse(b"", 302), FakeResponse(b"bad checksum"), FakeResponse(b"x" * 65537)],
)
def test_download_rejects_redirect_checksum_and_oversize(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    response: FakeResponse,
    license_failure: bool,
) -> None:
    responses = ([FakeResponse(SQL.encode())] if license_failure else []) + [
        copy.deepcopy(response)
    ]
    requests = mock_http(monkeypatch, responses)
    with pytest.raises(ValueError):
        evaluation.load_sources(manifest(), tmp_path, fetch=True)
    assert len(requests) == (2 if license_failure else 1)
    assert not (tmp_path / ("case-a.LICENSE" if license_failure else "case-a.py")).exists()


def test_fetch_is_explicit_pinned_and_never_overwrites(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests = mock_http(monkeypatch, [FakeResponse(SQL.encode()), FakeResponse(LICENSE)])
    with pytest.raises(OSError):
        evaluation.load_sources(manifest(), tmp_path)
    assert requests == []
    assert evaluation.load_sources(manifest(), tmp_path, fetch=True) == {"case-a": SQL}
    assert requests == [
        f"/owner/project/{'a' * 40}/app/views.py",
        f"/owner/project/{'a' * 40}/LICENSE",
    ]
    (tmp_path / "case-a.py").write_bytes(b"existing")
    with pytest.raises(ValueError):
        evaluation.load_sources(manifest(), tmp_path, fetch=True)
    assert (tmp_path / "case-a.py").read_bytes() == b"existing"


def test_total_byte_and_wall_clock_budgets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write_sources(tmp_path)
    monkeypatch.setattr(evaluation, "MAX_TOTAL_BYTES", len(SQL.encode()))
    with pytest.raises(ValueError, match="budget"):
        evaluation.load_sources(manifest(), tmp_path)
    (tmp_path / "case-a.py").unlink()
    ticks = iter([0.0, 121.0])
    monkeypatch.setattr("scripts.datasets.flask_python_eval.time.monotonic", lambda: next(ticks))
    with pytest.raises(ValueError, match="budget"):
        evaluation.load_sources(manifest(), tmp_path, fetch=True)


def test_download_total_budget_is_checked_before_writing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mock_http(monkeypatch, [FakeResponse(SQL.encode())])
    monkeypatch.setattr(evaluation, "MAX_TOTAL_BYTES", len(SQL.encode()) - 1)
    with pytest.raises(ValueError, match="budget"):
        evaluation.load_sources(manifest(), tmp_path, fetch=True)
    assert not (tmp_path / "case-a.py").exists()


def test_cli_no_execution_deterministic_output_and_no_source_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = tmp_path / "executed"
    source = f"from pathlib import Path\nPath({str(marker)!r}).touch()\n"
    data = manifest(
        case_dict(
            sha256=digest(source.encode()), label="safe", source_lines=None, sink_lines=[2, 2]
        )
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(data.model_dump_json())
    monkeypatch.setattr(evaluation, "MANIFEST_PATH", manifest_path)
    monkeypatch.setattr(evaluation, "scanner_revision", lambda: "b" * 40)
    write_sources(tmp_path, source)
    monkeypatch.setattr("sys.argv", ["flask_python_eval", "--sources", str(tmp_path)])
    assert evaluation.main() == 0
    first = capsys.readouterr()
    assert evaluation.main() == 0
    assert capsys.readouterr() == first
    report = json.loads(first.out)
    assert report["manifest_sha256"] == digest(manifest_path.read_bytes())
    assert report["scanner"]["revision"] == "b" * 40
    assert not marker.exists()
    assert str(tmp_path) not in first.out and "Path(" not in first.out
    assert first.err == ""


def test_cli_errors_are_concise_without_source_or_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "manifest.json"
    path.write_text('{"secret input": "DO NOT ECHO"}')
    monkeypatch.setattr(evaluation, "MANIFEST_PATH", path)
    monkeypatch.setattr("sys.argv", ["flask_python_eval", "--sources", str(tmp_path)])
    with pytest.raises(SystemExit) as error:
        evaluation.main()
    assert error.value.code == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "Cannot evaluate" in output.err
    assert "DO NOT ECHO" not in output.err and str(tmp_path) not in output.err
