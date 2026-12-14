"""Offline development regression checks. Fixture contents are parsed, never run."""

import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from flowrune.models import ScanResult
from flowrune.scanner import scan_snippet

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
JAVA = "java.sql.concatenated-untrusted-input"
PYTHON = "python.sqlite.concatenated-input"
READ = "python.filesystem.untrusted-read-path"
JS = "javascript.sqlite.concatenated-argv"
TS = "typescript.sqlite.concatenated-argv"


@dataclass(frozen=True)
class Case:
    name: str
    rule: str
    lines: tuple[int, int] | None = None
    warning: tuple[str, int] | None = None

    @property
    def kind(self) -> str:
        if self.warning:
            return "limited"
        return "positive" if self.lines else "negative"

    @property
    def language(self) -> str:
        return self.rule.split(".")[0]


CASES = (
    Case("java/Vulnerable.java", JAVA, (6, 8)),
    Case("java/Safe.java", JAVA),
    Case("jdbc-resources/ResourceQuery.java", JAVA, (8, 10)),
    Case("jdbc-resources/BoundResourceQuery.java", JAVA),
    Case("java-conditionals/ConditionalQuery.java", JAVA, (9, 10)),
    Case("java-conditionals/SeparateBranches.java", JAVA, warning=("BRANCH_VALUE_DIVERGENCE", 9)),
    Case("python/concatenated.py", PYTHON, (6, 8)),
    Case("python/cursor_concatenated.py", PYTHON, (7, 8)),
    Case("python/parameterized.py", PYTHON),
    Case("flask-sqlite/concatenated.py", PYTHON, (10, 13)),
    Case("flask-sqlite/parameterized.py", PYTHON),
    Case("flask-paths/untrusted_read.py", READ, (7, 9)),
    Case("flask-paths/fixed_read.py", READ),
    Case("flask-paths/hard_negatives.py", READ),
    Case("flask-paths/fixed_selection.py", READ, warning=("UNSUPPORTED_FLOW", 8)),
    Case("javascript/concatenated.js", JS, (4, 6)),
    Case("javascript/parameterized.js", JS),
    Case("typescript/concatenated.ts", TS, (4, 6)),
    Case("typescript/parameterized.ts", TS),
    Case("sql-interpolation/python/interpolated.py", PYTHON, (4, 6)),
    Case("sql-interpolation/python/parameterized.py", PYTHON),
    Case("sql-interpolation/javascript/interpolated.js", JS, (4, 6)),
    Case("sql-interpolation/javascript/parameterized.js", JS),
    Case("sql-interpolation/typescript/interpolated.ts", TS, (4, 6)),
    Case("sql-interpolation/typescript/parameterized.ts", TS),
)

BROKEN = {
    "java": "class A { int a }",
    "javascript": "const value =",
    "python": "def broken(:\n",
    "typescript": "const value: string =",
}


def differences(case: Case, result: ScanResult) -> list[str]:
    issues = []
    summary = result.summary
    if (summary.files_discovered, summary.files_analyzed, summary.errors) != (1, 1, 0):
        issues.append("analysis failed or skipped")
    if summary.findings != len(result.findings):
        issues.append("inconsistent finding count")
    if len(result.findings) != int(case.lines is not None):
        issues.append(
            "missing finding" if not result.findings else "unexpected or duplicate finding"
        )
    elif case.lines:
        finding = result.findings[0]
        evidence = finding.evidence
        if finding.rule_id != case.rule or finding.cwe != [
            "CWE-22" if case.rule == READ else "CWE-89"
        ]:
            issues.append("wrong rule or CWE")
        if (evidence.source.start_line, evidence.sink.start_line) != case.lines or (
            finding.location != evidence.sink
            or evidence.flow[0].location != evidence.source
            or evidence.flow[-1].location != evidence.sink
        ):
            issues.append("evidence drift")
    actual = [
        (d.code, d.level, d.location.start_line if d.location else None) for d in result.diagnostics
    ]
    expected = [(case.warning[0], "warning", case.warning[1])] if case.warning else []
    if actual != expected:
        issues.append("diagnostic drift")
    return issues


def main() -> int:
    totals: dict[str, Counter[str]] = {}
    failures = {}
    for case in CASES:
        counts = totals.setdefault(case.rule, Counter())
        counts[case.kind] += 1
        result = scan_snippet((FIXTURES / case.name).read_text(encoding="utf-8"), case.language)
        issues = differences(case, result)
        if issues:
            failures[case.name] = issues
        else:
            counts["passed"] += 1
    for language, code in BROKEN.items():
        result = scan_snippet(code, language)
        if (
            result.summary.errors != 1
            or result.summary.files_analyzed
            or result.findings
            or [(d.code, d.level) for d in result.diagnostics] != [("PARSE_ERROR", "error")]
        ):
            failures[f"malformed/{language}"] = ["expected parse error"]
    print(
        json.dumps(
            {
                "suite": "development-fixtures",
                "by_rule": totals,
                "malformed_languages": sorted(BROKEN),
                "failures": failures,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
