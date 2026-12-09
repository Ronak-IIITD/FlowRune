import json
import shutil
import subprocess
from pathlib import Path

import pytest
from flowrune import __version__
from flowrune.registry import RULES
from flowrune.sarif import sarif_log
from flowrune.scanner import scan_path

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures/java"


def scan_sarif(path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["flowrune", "scan", str(path), "--format", "sarif", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_export_keeps_rule_fingerprint_and_flow(tmp_path: Path) -> None:
    name = "nested/é #100%?.java"
    source = tmp_path / name
    source.parent.mkdir()
    shutil.copyfile(FIXTURES / "Vulnerable.java", source)
    result = scan_path(tmp_path)
    run = scan_sarif(tmp_path)
    assert run.returncode == 1
    assert run.stderr == ""
    report = json.loads(run.stdout)
    assert report["version"] == "2.1.0"
    (analysis,) = report["runs"]
    driver = analysis["tool"]["driver"]
    assert driver["name"] == "FlowRune"
    assert driver["semanticVersion"] == __version__
    (rule,) = driver["rules"]
    assert "CWE-89" in rule["properties"]["tags"]
    (finding,) = analysis["results"]
    (original,) = result.findings
    assert finding["ruleId"] == rule["id"] == original.rule_id
    assert finding["ruleIndex"] == 0
    assert finding["partialFingerprints"]["tracewardFingerprint/v1"] == original.fingerprint
    assert finding["level"] == "warning"
    assert finding["properties"]["severity"] == "high"
    assert finding["properties"]["evidenceLevel"] == "heuristic_candidate"
    assert finding["locations"] == [
        {
            "physicalLocation": {
                "artifactLocation": {
                    "uri": "nested/%C3%A9%20%23100%25%3F.java",
                    "uriBaseId": "%SRCROOT%",
                },
                "region": {"startLine": 8, "endLine": 8},
            }
        }
    ]
    flow = finding["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [item["kinds"][0] for item in flow] == [step.kind for step in original.evidence.flow]
    assert [item["location"]["physicalLocation"]["region"]["startLine"] for item in flow] == [
        step.location.start_line for step in original.evidence.flow
    ]
    assert "snippet" not in run.stdout
    assert str(tmp_path) not in run.stdout


def test_legacy_report_exports_current_driver_name() -> None:
    result = scan_path(FIXTURES / "Safe.java")
    result.scanner.name = "TraceWard"
    assert sarif_log(result, 0)["runs"][0]["tool"]["driver"]["name"] == "FlowRune"


@pytest.mark.parametrize(
    ("file", "args", "expected"),
    [
        ("Safe.java", (), 0),
        ("Safe.java", ("--fail-on-partial",), 3),
        ("Vulnerable.java", ("--fail-on", "none"), 0),
    ],
)
def test_report_preserves_exit_policy(
    file: str, args: tuple[str, ...], expected: int, tmp_path: Path
) -> None:
    output = tmp_path / "flowrune.sarif"
    run = scan_sarif(FIXTURES / file, "--output", str(output), *args)
    assert run.returncode == expected
    assert run.stdout == ""
    (analysis,) = json.loads(output.read_text())["runs"]
    (invocation,) = analysis["invocations"]
    assert invocation["executionSuccessful"] is True
    assert invocation["exitCode"] == expected
    assert analysis["properties"]["coverage"]["partial"] is True
    assert len(analysis["results"]) == (1 if file == "Vulnerable.java" else 0)


def test_parse_failure_produces_tool_notification(tmp_path: Path) -> None:
    source = tmp_path / "Broken.java"
    source.write_text("class Broken { void x( {", encoding="utf-8")
    run = scan_sarif(source)
    assert run.returncode == 2
    (analysis,) = json.loads(run.stdout)["runs"]
    (invocation,) = analysis["invocations"]
    assert not invocation["executionSuccessful"]
    assert invocation["exitCode"] == 2
    assert analysis["results"] == []
    (error,) = invocation["toolExecutionNotifications"]
    assert error["level"] == "error"
    assert "PARSE_ERROR" in error["message"]["text"]
    assert error["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == source.name


def test_relative_reports_match_across_checkout_roots(tmp_path: Path) -> None:
    first_root = tmp_path / "one"
    second_root = tmp_path / "two"
    shutil.copytree(FIXTURES, first_root)
    shutil.copytree(FIXTURES, second_root)
    first, second = scan_sarif(first_root), scan_sarif(second_root)
    assert first.returncode == second.returncode == 1
    assert first.stdout == second.stdout


def test_missing_path_is_an_error_without_a_source_location(tmp_path: Path) -> None:
    run = scan_sarif(tmp_path / "missing.java")
    assert run.returncode == 2
    notification = json.loads(run.stdout)["runs"][0]["invocations"][0][
        "toolExecutionNotifications"
    ][0]
    assert "INVALID_PATH" in notification["message"]["text"]
    assert "locations" not in notification


@pytest.mark.parametrize(
    ("directories", "category"),
    [
        (["java"], "java-cwe89/"),
        (["python"], "python-cwe89/"),
        (["javascript"], "javascript-cwe89/"),
        (["typescript"], "typescript-cwe89/"),
        (["java", "python"], "local-cwe89/"),
        ([], "local-cwe89/"),
    ],
)
def test_automation_category_depends_on_languages_not_rule_count(
    directories: list[str], category: str
) -> None:
    result = scan_path(FIXTURES / "Safe.java")
    result.coverage.languages_detected = directories
    (run,) = sarif_log(result, 0)["runs"]
    assert run["automationDetails"]["id"] == category
    assert {rule["id"] for rule in run["tool"]["driver"]["rules"]} == {
        rule.id for rule in RULES.values() if rule.language in directories
    }
    if "python" in directories:
        assert {rule["properties"]["tags"][-1] for rule in run["tool"]["driver"]["rules"]} == {
            "CWE-22",
            "CWE-89",
        }


def test_mixed_rules_resolve_to_correct_sarif_descriptors(tmp_path: Path) -> None:
    shutil.copy(FIXTURES / "Vulnerable.java", tmp_path)
    shutil.copy(FIXTURES.parent / "python/concatenated.py", tmp_path)
    shutil.copy(FIXTURES.parent / "javascript/concatenated.js", tmp_path)
    shutil.copy(FIXTURES.parent / "typescript/concatenated.ts", tmp_path)
    shutil.copy(FIXTURES.parent / "flask-paths/untrusted_read.py", tmp_path)
    run = scan_sarif(tmp_path)
    assert run.returncode == 1
    (analysis,) = json.loads(run.stdout)["runs"]
    rules = analysis["tool"]["driver"]["rules"]
    assert {r["ruleId"] for r in analysis["results"]} == {
        "java.sql.concatenated-untrusted-input",
        "python.sqlite.concatenated-input",
        "javascript.sqlite.concatenated-argv",
        "typescript.sqlite.concatenated-argv",
        "python.filesystem.untrusted-read-path",
    }
    assert analysis["automationDetails"]["id"] == "local-cwe89/"
    assert analysis["properties"]["coverage"]["supported_checks"] == ["CWE-22", "CWE-89"]
    for item in analysis["results"]:
        assert rules[item["ruleIndex"]]["id"] == item["ruleId"]


def test_flask_query_parameter_trace_in_sarif() -> None:
    run = scan_sarif(FIXTURES.parent / "flask-sqlite")
    assert run.returncode == 1
    (analysis,) = json.loads(run.stdout)["runs"]
    (finding,) = analysis["results"]
    rule = analysis["tool"]["driver"]["rules"][finding["ruleIndex"]]
    assert rule["id"] == finding["ruleId"] == "python.sqlite.concatenated-input"
    assert rule["properties"]["ruleVersion"] == "0.4.0"
    (code_flow,) = finding["codeFlows"]
    (thread,) = code_flow["threadFlows"]
    source, *_, sink = thread["locations"]
    assert source["kinds"] == ["source"]
    assert source["location"]["message"]["text"].startswith("flask.request.args")
    assert sink["kinds"] == ["sink"]
    assert sink["location"]["message"]["text"] == "sqlite3.Connection.execute"


@pytest.mark.parametrize(("name", "count"), [("untrusted_read.py", 1), ("fixed_read.py", 0)])
def test_flask_file_read_fixture_in_sarif(name: str, count: int) -> None:
    source = FIXTURES.parent / "flask-paths" / name
    original = scan_path(source)
    cli = scan_sarif(source)
    assert cli.returncode == count
    assert cli.stderr == ""
    (run,) = json.loads(cli.stdout)["runs"]
    assert run["automationDetails"]["id"] == "python-cwe89/"
    assert run["properties"]["coverage"] == original.coverage.model_dump()
    assert run["properties"]["summary"]["errors"] == 0
    assert run["invocations"][0]["toolExecutionNotifications"] == []
    rules = run["tool"]["driver"]["rules"]
    assert {rule["properties"]["tags"][-1] for rule in rules} == {"CWE-22", "CWE-89"}
    assert len(run["results"]) == count
    for finding, exported in zip(original.findings, run["results"], strict=True):
        descriptor = rules[exported["ruleIndex"]]
        assert descriptor["id"] == exported["ruleId"] == "python.filesystem.untrusted-read-path"
        assert descriptor["shortDescription"]["text"] == "Potential path traversal in file read"
        assert descriptor["properties"]["tags"] == ["security", "CWE-22"]
        assert exported["partialFingerprints"]["tracewardFingerprint/v1"] == finding.fingerprint
        (flow,) = exported["codeFlows"]
        (thread,) = flow["threadFlows"]
        assert thread["locations"][0]["location"]["message"]["text"].startswith(
            "flask.request.args"
        )
        assert thread["locations"][-1]["location"]["message"]["text"] == "builtins.open"
        assert exported["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == name


def test_combined_python_rules_keep_sql_identity_and_reporting(tmp_path: Path) -> None:
    code = (FIXTURES.parent / "flask-sqlite/concatenated.py").read_text()
    source = tmp_path / "combined.py"
    source.write_text(code)
    (sql_before,) = scan_path(source).findings
    source.write_text(code.replace('    return "done"', '    open(name)\n    return "done"'))
    result = scan_path(source)
    assert not result.diagnostics
    assert result.summary.findings == 2
    by_cwe = {finding.cwe[0]: finding for finding in result.findings}
    sql, path = by_cwe["CWE-89"], by_cwe["CWE-22"]
    assert sql == sql_before
    assert path.cwe == ["CWE-22"] and sql.cwe == ["CWE-89"]
    cli = scan_sarif(source)
    assert cli.returncode == 1
    assert json.loads(cli.stdout) == sarif_log(result, 1)
    text = subprocess.run(["flowrune", "scan", str(source)], capture_output=True, text=True)
    assert text.returncode == 1
    assert "HIGH CWE-89" in text.stdout and "HIGH CWE-22" in text.stdout
