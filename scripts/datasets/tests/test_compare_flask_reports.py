import json
from copy import deepcopy
from pathlib import Path

import pytest

from scripts.datasets.compare_flask_reports import Report, compare

DOCS = Path(__file__).resolve().parents[3] / "docs/evaluation"


def read(name: str) -> Report:
    return json.loads((DOCS / f"flask-python-{name}.json").read_bytes())


def test_reviewed_comparison_separates_diagnostics_from_detection() -> None:
    after = read("named-imports-report")
    after["cases"].reverse()
    result = compare(read("reviewed-baseline"), after)
    assert len(result["diagnostics"]) == 5
    assert result["outcomes"] == {}
    assert result["after"]["metrics"]["precision"] is None
    assert result["after"]["metrics"]["recall"] == 0
    assert result["after"]["stopped_early"] == 5


def test_rejects_exploratory_and_inconsistent_snapshots() -> None:
    baseline = read("reviewed-baseline")
    with pytest.raises(ValueError):
        compare(baseline, read("realworld-report"))
    for key, value in [
        ("id", baseline["cases"][1]["id"]),
        ("label", "safe"),
        ("matched_findings", 1),
        ("failed", 0),
    ]:
        other = deepcopy(baseline)
        other["cases"][0][key] = value
        with pytest.raises(ValueError):
            compare(baseline, other)
    for key, value in [("manifest_sha256", "0" * 64), ("cases", baseline["cases"][1:])]:
        with pytest.raises(ValueError):
            compare(baseline, {**baseline, key: value})


def test_failure_distinct_from_zero_matches() -> None:
    baseline = read("reviewed-baseline")
    other = deepcopy(baseline)
    row = other["cases"][0]
    row["failed"] = True
    change = compare(baseline, other)["outcomes"][row["id"]]
    assert change["before"]["matched"] == 0
    assert change["after"]["matched"] is None
