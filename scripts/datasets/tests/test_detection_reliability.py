import json
from dataclasses import replace

import pytest
from flowrune.registry import RULES, SUPPORTED_LANGUAGES
from flowrune.scanner import scan_snippet

from scripts.datasets import detection_reliability as suite


def test_fixtures_cover_registry_and_all_controls() -> None:
    names = [case.name for case in suite.CASES]
    assert len(names) == len(set(names))
    assert set(names) == {
        p.relative_to(suite.FIXTURES).as_posix()
        for p in suite.FIXTURES.rglob("*")
        if p.suffix in {".py", ".java", ".js", ".ts"}
    }
    for kind in ("positive", "negative"):
        assert {case.rule for case in suite.CASES if case.kind == kind} == set(RULES)
    assert set(suite.BROKEN) == SUPPORTED_LANGUAGES


def test_report_fails_on_drift(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert suite.main() == 0
    report = json.loads(capsys.readouterr().out)
    assert report["failures"] == {}
    assert sum(counts["passed"] for counts in report["by_rule"].values()) == len(suite.CASES)
    case = next(c for c in suite.CASES if c.warning)
    monkeypatch.setattr(suite, "CASES", (replace(case, warning=None),))
    assert suite.main() == 1
    assert json.loads(capsys.readouterr().out)["failures"] == {case.name: ["diagnostic drift"]}


def test_rejects_misses_false_positives_duplicates_and_wrong_evidence() -> None:
    case = next(c for c in suite.CASES if c.lines)
    positive = scan_snippet((suite.FIXTURES / case.name).read_text(), case.language)
    assert "missing finding" in suite.differences(
        case, positive.model_copy(update={"findings": []})
    )
    assert "unexpected or duplicate finding" in suite.differences(
        replace(case, lines=None), positive
    )
    duplicate = positive.model_copy(update={"findings": positive.findings * 2})
    assert "unexpected or duplicate finding" in suite.differences(case, duplicate)
    assert "wrong rule or CWE" in suite.differences(replace(case, rule=suite.READ), positive)
    assert "evidence drift" in suite.differences(replace(case, lines=(1, 2)), positive)
