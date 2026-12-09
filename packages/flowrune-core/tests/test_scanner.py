import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from flowrune.cli import exit_code, main, render_text
from flowrune.java import JavaAnalysis
from flowrune.models import ScanResult
from flowrune.registry import RULES, SUPPORTED_LANGUAGES
from flowrune.scanner import MAX_FILE_BYTES, finish, new_result, scan_path, scan_snippet
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[3]
PARAMS = "HttpServletRequest request, Statement statement, Connection connection"


def snippet(body: str, params: str = PARAMS) -> str:
    return f"class Demo {{ void find({params}) throws Exception {{ {body} }} }}"


@pytest.mark.parametrize(
    "body",
    [
        'statement.executeQuery("SELECT " + request.getParameter("id"));',
        'String id=request.getParameter("id"); String q="SELECT "+id; statement.execute(q);',
        'String id=request.getHeader("X-Id"); String q="SELECT "; q+=id; statement.addBatch(q);',
        'String id=request.getParameter("id"); String a=id; statement.executeUpdate("Q"+a);',
        'connection.prepareStatement("SELECT " + request.getParameter("id"));',
        'String q=("SELECT "+(request.getParameter("id"))); statement.executeQuery(q);',
    ],
)
def test_positive_local_flows(body: str) -> None:
    result = scan_snippet(snippet(body))
    assert result.summary.errors == 0
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.evidence.flow[0].kind == "source"
    assert finding.evidence.flow[-1].kind == "sink"
    assert finding.evidence_level == "heuristic_candidate"
    assert finding.evidence.uncertainties


@pytest.mark.parametrize(
    "body",
    [
        'statement.executeQuery("SELECT " + "constant");',
        'String q="SELECT "+request.getParameter("id");',
        '// statement.executeQuery("SELECT " + request.getParameter("id"));\n',
        'String sql="statement.executeQuery(request.getParameter(id))";',
        'String id=request.getParameter("id"); id="fixed"; statement.executeQuery("Q"+id);',
        'String id=request.getParameter("id"); String q="Q"+id; q="fixed"; statement.execute(q);',
        'PreparedStatement p=connection.prepareStatement("SELECT ?"); '
        'p.setString(1,request.getParameter("id")); p.executeQuery();',
        'return; statement.executeQuery("SELECT "+request.getParameter("id"));',
        'Object other=new Object(); other.executeQuery("Q"+request.getParameter("id"));',
    ],
)
def test_negative_controls(body: str) -> None:
    assert scan_snippet(snippet(body)).findings == []


def test_method_scope_isolation() -> None:
    code = 'class D { void a(HttpServletRequest r){String x=r.getParameter("id");} '
    code += 'void b(Statement s){s.executeQuery("Q"+x);} }'
    assert not scan_snippet(code).findings


def test_call_condition_is_explicitly_unsupported() -> None:
    result = scan_snippet(
        snippet(
            'String id=request.getParameter("id"); if(check()){id="fixed";} '
            'statement.executeQuery("Q"+id);'
        )
    )
    assert not result.findings
    assert any(d.code == "UNSUPPORTED_FLOW" for d in result.diagnostics)
    assert result.coverage.partial


def test_unresolved_call_diagnostic() -> None:
    result = scan_snippet(snippet('String x=escape(request.getParameter("id"));'))
    assert any(d.code == "UNRESOLVED_CALL" for d in result.diagnostics)


def test_fixtures_and_exact_lines() -> None:
    result = scan_path(ROOT / "fixtures/java")
    assert result.summary.files_analyzed == 2
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.location.path == "Vulnerable.java"
    assert finding.location.start_line == 8
    assert finding.location.start_column == 9
    assert finding.evidence.source.start_line == 6


def test_utf8_byte_columns_and_ir() -> None:
    code = snippet('String café="🍵"; statement.executeQuery("Q"+request.getParameter("id"));')
    analysis = JavaAnalysis(code.encode(), "unicode.java")
    analysis.analyze()
    assert len(analysis.units) == 1
    assert len(analysis.calls) == 2
    loc = analysis.findings[0].location
    assert loc.start_column == code.encode().index(b"statement.executeQuery") + 1


def test_parse_error_and_unsupported_language() -> None:
    bad = scan_snippet("class Broken { void x( {")
    assert bad.summary.errors
    assert bad.summary.files_analyzed == 0
    assert any(d.location for d in bad.diagnostics)
    unsupported = scan_snippet("package main", "go")
    assert unsupported.diagnostics[0].code == "UNSUPPORTED_LANGUAGE"
    assert unsupported.summary.files_analyzed == 0


def test_stable_fingerprints_across_roots(tmp_path: Path) -> None:
    code = snippet('statement.executeQuery("Q"+request.getParameter("id"));')
    results = []
    for name in ["a", "b"]:
        directory = tmp_path / name
        directory.mkdir()
        (directory / "D.java").write_text(code)
        results.append(scan_path(directory))
    assert results[0].scan_id != results[1].scan_id
    assert results[0].findings == results[1].findings


def test_schema_matches_committed_contract() -> None:
    schema = json.loads((ROOT / "schemas/scan-result.schema.json").read_text())
    assert schema == ScanResult.model_json_schema()
    Draft202012Validator.check_schema(schema)
    result = scan_path(ROOT / "fixtures/java")
    Draft202012Validator(schema).validate(result.model_dump())


def test_report_branding_and_legacy_report_parsing() -> None:
    report = scan_snippet("class Demo {}").model_dump()
    assert report["scanner"]["name"] == "FlowRune"
    report["scanner"]["name"] = "TraceWard"
    assert ScanResult.model_validate(report).scanner.name == "TraceWard"
    schema = json.loads((ROOT / "schemas/scan-result.schema.json").read_text())
    Draft202012Validator(schema).validate(report)


@pytest.mark.parametrize("command", ["flowrune", "traceward"])
def test_canonical_cli_branding_and_legacy_alias(command: str) -> None:
    run = subprocess.run([command, "--version"], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith("FlowRune ")


@pytest.mark.parametrize("command", ["flowrune-ml", "traceward-ml"])
def test_ml_cli_and_legacy_alias(command: str) -> None:
    run = subprocess.run([command, "--help"], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    assert "fetch-juliet" in run.stdout


def test_discovery_and_symlink_boundary(tmp_path: Path) -> None:
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules/ignored.java").write_text("bad")
    (tmp_path / "ok.java").write_text("class D {}")
    (tmp_path / "skip.java").write_text("bad")
    (tmp_path / "external.java").symlink_to(ROOT / "fixtures/java/Vulnerable.java")
    (tmp_path / "other.go").write_text("package main")
    result = scan_path(tmp_path, ("skip.java",))
    assert result.summary.files_analyzed == 1
    assert {d.code for d in result.diagnostics} == {"SYMLINK_SKIPPED", "UNSUPPORTED_LANGUAGE"}
    assert result.coverage.languages_detected == ["go", "java"]
    assert scan_path(tmp_path / "external.java").summary.errors == 1


def test_invalid_bytes_and_size(tmp_path: Path) -> None:
    for value, expected in [
        (b"\xff", "INVALID_ENCODING"),
        (b"\0", "BINARY_INPUT"),
        (b"x" * (MAX_FILE_BYTES + 1), "INPUT_TOO_LARGE"),
    ]:
        file = tmp_path / "D.java"
        file.write_bytes(value)
        assert scan_path(file).diagnostics[0].code == expected
    assert scan_snippet("x" * (MAX_FILE_BYTES + 1)).summary.errors == 1


def test_fifo_never_blocks(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe.java")
    assert scan_path(tmp_path).diagnostics[0].code == "SPECIAL_FILE_SKIPPED"


def test_limits_are_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import flowrune.scanner as scanner

    (tmp_path / "D.java").write_text("class D {}")
    monkeypatch.setattr(scanner, "MAX_FILES", 0)
    assert scan_path(tmp_path).diagnostics[0].code == "FILE_LIMIT"
    monkeypatch.setattr(scanner, "MAX_FILES", 10)
    monkeypatch.setattr(scanner, "MAX_TOTAL_BYTES", 1)
    assert scan_path(tmp_path).diagnostics[0].code == "BYTE_LIMIT"


def test_exit_codes() -> None:
    vulnerable = scan_path(ROOT / "fixtures/java/Vulnerable.java")
    safe = scan_path(ROOT / "fixtures/java/Safe.java")
    assert exit_code(vulnerable, "high", "medium", False) == 1
    assert exit_code(vulnerable, "high", "high", False) == 0
    assert exit_code(vulnerable, "none", "medium", False) == 0
    assert exit_code(safe, "high", "medium", True) == 3
    assert exit_code(scan_snippet("class {"), "high", "medium", True) == 2


@pytest.mark.parametrize(
    "languages",
    [[], ["go"], ["java"], ["javascript"], ["typescript"], ["python"], ["java", "python"]],
)
def test_coverage_removes_only_supported_cwes(languages: list[str]) -> None:
    result = new_result("snippet")
    original_unsupported = result.coverage.unsupported_checks.copy()
    result.coverage.languages_detected = languages
    finish(result, time.monotonic())
    supported = (
        ["CWE-22", "CWE-89"]
        if "python" in languages
        else (["CWE-89"] if SUPPORTED_LANGUAGES.intersection(languages) else [])
    )
    assert result.coverage.supported_checks == supported
    assert result.coverage.unsupported_checks == (
        ([] if supported else ["CWE-89"])
        + [cwe for cwe in original_unsupported if cwe not in supported]
    )
    assert not set(supported).intersection(result.coverage.unsupported_checks)
    if "python" in languages:
        assert any(
            "CWE-22 tracks Flask request.args to the positional or file= path of builtins.open()"
            in note
            for note in result.coverage.limitations
        )


@pytest.mark.parametrize("language", ["java", "python"])
def test_rules_list_is_one_json_document(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    language: str,
) -> None:
    monkeypatch.setattr("sys.argv", ["flowrune", "rules", "list", "--language", language])
    assert main() == 0
    rules = json.loads(capsys.readouterr().out)
    expected = [rule.model_dump() for rule in RULES.values() if rule.language == language]
    assert rules == (expected[0] if len(expected) == 1 else expected)
    if language == "java":
        assert isinstance(rules, dict)
        assert rules["id"] == "java.sql.concatenated-untrusted-input"
    else:
        assert isinstance(rules, list)
        assert {rule["cwe"] for rule in rules} == {"CWE-22", "CWE-89"}


def test_text_uses_finding_cwes_and_vulnerability_scanner_banner() -> None:
    result = scan_path(ROOT / "fixtures/java/Vulnerable.java")
    result.findings[0].cwe = ["CWE-22", "CWE-89"]
    text = render_text(result)
    assert "static vulnerability scanner" in text
    assert "HIGH CWE-22, CWE-89" in text
    help_output = subprocess.check_output(["flowrune", "--help"], text=True)
    assert "static vulnerability scanner" in help_output


def test_installed_cli(tmp_path: Path) -> None:
    for command in [["--version"], ["doctor"], ["rules", "list", "--language", "java"]]:
        run = subprocess.run(["flowrune", *command], capture_output=True, text=True)
        assert run.returncode == 0, run.stderr
    output = tmp_path / "result.json"
    run = subprocess.run(
        [
            "flowrune",
            "scan",
            str(ROOT / "fixtures/java"),
            "--format",
            "json",
            "--output",
            str(output),
        ],
        capture_output=True,
        text=True,
    )
    assert run.returncode == 1
    assert ScanResult.model_validate_json(output.read_text()).summary.findings == 1
    assert run.stdout == ""


@pytest.mark.parametrize("scan_kind", ["file", "directory"])
@pytest.mark.parametrize("alias", ["same", "symlink", "hardlink"])
@pytest.mark.parametrize(
    "source_case", ["valid", "invalid", "language-filter", "exclude", "default-exclude", "go"]
)
def test_cli_output_preserves_source_aliases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    scan_kind: str,
    alias: str,
    source_case: str,
) -> None:
    root = tmp_path / "project"
    directory = root / ("node_modules" if source_case == "default-exclude" else "nested")
    directory.mkdir(parents=True)
    source = directory / ("demo.go" if source_case == "go" else "Demo.java")
    original = b"\xff\0original source\n" if source_case == "invalid" else b"class Demo {}\r\n"
    source.write_bytes(original)
    output = source
    if alias != "same":
        output = tmp_path / "report.json"
        if alias == "symlink":
            output.symlink_to(source)
        else:
            output.hardlink_to(source)
    args = []
    if source_case == "language-filter":
        args = ["--language", "python"]
    elif source_case == "exclude":
        args = ["--exclude", source.name if scan_kind == "file" else directory.name]

    command = [
        "flowrune",
        "scan",
        str(source if scan_kind == "file" else root),
        "--output",
        str(output),
        *args,
    ]
    monkeypatch.setattr(sys, "argv", command)
    status = main()
    captured = capsys.readouterr()
    if (scan_kind, alias, source_case) == ("file", "same", "valid"):
        run = subprocess.run(command, capture_output=True, text=True)
        assert (run.returncode, run.stdout, run.stderr) == (status, captured.out, captured.err)

    assert source.read_bytes() == output.read_bytes() == original
    assert status == 2
    assert captured.out == ""
    assert "Unsafe report output:" in captured.err


@pytest.mark.parametrize("source_case", ["unknown", "symlink", "missing"])
def test_cli_output_preserves_rejected_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    source_case: str,
) -> None:
    source = tmp_path / ("input.txt" if source_case == "unknown" else "Demo.java")
    original = b"class Demo {}\r\n"
    target = tmp_path / "target.java"
    if source_case == "symlink":
        target.write_bytes(original)
        source.symlink_to(target)
    elif source_case != "missing":
        source.write_bytes(original)

    monkeypatch.setattr(sys, "argv", ["flowrune", "scan", str(source), "--output", str(source)])
    status = main()
    captured = capsys.readouterr()

    if source_case == "missing":
        assert not source.exists()
    else:
        assert source.read_bytes() == original
    assert status == 2
    assert captured.out == ""
    assert "Unsafe report output:" in captured.err


@pytest.mark.parametrize("scan_kind", ["file", "directory"])
@pytest.mark.parametrize("link_kind", ["symlink", "hardlink"])
def test_cli_output_rejects_linked_reports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    scan_kind: str,
    link_kind: str,
) -> None:
    root = tmp_path / "project"
    root.mkdir()
    source = root / "Demo.java"
    source.write_bytes(b"class Demo {}\n")
    previous_report = tmp_path / "previous.json"
    original = b"previous report\n"
    previous_report.write_bytes(original)
    output = tmp_path / "report.json"
    if link_kind == "symlink":
        output.symlink_to(previous_report)
    else:
        output.hardlink_to(previous_report)

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "flowrune",
            "scan",
            str(source if scan_kind == "file" else root),
            "--output",
            str(output),
        ],
    )
    status = main()
    captured = capsys.readouterr()

    assert output.read_bytes() == previous_report.read_bytes() == original
    assert status == 2
    assert captured.out == ""
    assert "Unsafe report output:" in captured.err


@pytest.mark.parametrize("inside_root", [False, True])
@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("output_format", ["text", "json", "sarif"])
def test_cli_output_allows_reports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    inside_root: bool,
    existing: bool,
    output_format: str,
) -> None:
    root = tmp_path / "project"
    root.mkdir()
    source = root / "Demo.java"
    original = b"class Demo {}\r\n"
    source.write_bytes(original)
    output = (root if inside_root else tmp_path) / "report.json"
    if existing:
        output.write_bytes(b"previous report")

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "flowrune",
            "scan",
            str(root),
            "--format",
            output_format,
            "--output",
            str(output),
        ],
    )
    status = main()
    captured = capsys.readouterr()

    assert status == 0
    assert captured.out == captured.err == ""
    assert source.read_bytes() == original
    report = output.read_text()
    if output_format == "json":
        assert ScanResult.model_validate_json(report).summary.files_analyzed == 1
    elif output_format == "sarif":
        assert json.loads(report)["version"] == "2.1.0"
    else:
        assert "1/1 files analyzed" in report


@pytest.mark.parametrize("output_kind", ["directory", "missing-parent"])
def test_cli_output_write_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    output_kind: str,
) -> None:
    source = tmp_path / "Demo.java"
    original = b"class Demo {}\r\n"
    source.write_bytes(original)
    output = tmp_path if output_kind == "directory" else tmp_path / "missing" / "report.json"

    monkeypatch.setattr(
        sys,
        "argv",
        ["flowrune", "scan", str(source), "--output", str(output)],
    )
    status = main()
    captured = capsys.readouterr()

    assert status == 2
    assert captured.out == ""
    assert "Cannot write report output." in captured.err
    assert source.read_bytes() == original


def test_cli_shows_locations_and_scan_policy(tmp_path: Path) -> None:
    java = ROOT / "fixtures/java/Vulnerable.java"
    run = subprocess.run(["flowrune", "scan", str(java)], capture_output=True, text=True)
    assert run.returncode == 1
    assert "Vulnerable.java:8:9" in run.stdout
    assert "source: line 6" in run.stdout and "sink: line 8" in run.stdout
    assert "PARTIAL COVERAGE" in run.stdout

    missing = subprocess.run(
        ["flowrune", "scan", str(tmp_path / "missing.java")], capture_output=True, text=True
    )
    assert missing.returncode == 2 and "INVALID_PATH" in missing.stdout
    strict = subprocess.run(["flowrune", "scan", str(java), "--fail-on-partial"])
    assert strict.returncode == 3
    failed_write = subprocess.run(
        ["flowrune", "scan", str(java), "--output", str(tmp_path)], capture_output=True, text=True
    )
    assert failed_write.returncode == 2 and "Cannot write report" in failed_write.stderr


def test_unrecognized_file_and_empty_directory(tmp_path: Path) -> None:
    unknown = tmp_path / "only.txt"
    unknown.write_text("unrecognized file")
    assert scan_path(unknown).summary.errors
    result = scan_path(tmp_path)
    assert result.summary.files_analyzed == 0
    assert "NO_SUPPORTED_FILES" in {d.code for d in result.diagnostics}


def test_resource_fixture_evidence() -> None:
    result = scan_path(ROOT / "fixtures/jdbc-resources")
    assert result.summary.files_analyzed == 2
    assert result.diagnostics == []
    (finding,) = result.findings
    assert finding.location.path == "ResourceQuery.java"
    assert [(step.kind, step.location.start_line) for step in finding.evidence.flow] == [
        ("source", 8),
        ("assignment", 8),
        ("concatenation", 10),
        ("concatenation", 10),
        ("sink", 10),
    ]


def test_multiple_resources_in_declaration_order() -> None:
    body = (
        "try (java.sql.Connection c = open(); "
        'PreparedStatement p = c.prepareStatement("Q"+request.getHeader("id"))) { p.execute(); }'
    )
    (finding,) = scan_snippet(snippet(body)).findings
    assert finding.evidence.flow[-1].symbol == "Connection.prepareStatement"


def test_nested_resource_scopes_preserve_only_outer_locals() -> None:
    result = scan_snippet(
        snippet(
            'String outer = ""; try (statement) { { String inner=request.getHeader("id"); '
            'outer="Q"+inner; } } statement.executeQuery(outer); '
            'String inner="constant"; statement.executeQuery("Q"+inner);'
        )
    )
    assert result.diagnostics == []
    assert len(result.findings) == 1


def test_resource_receiver_expires_before_field_use() -> None:
    code = (
        "class D { Other s; void f(Connection c, HttpServletRequest r) {"
        'try (Statement s=c.createStatement()) {} s.executeQuery("Q"+r.getHeader("id")); } }'
    )
    assert not scan_snippet(code).findings


@pytest.mark.parametrize("handler", ["catch(Exception e) {}", "finally {}"])
def test_resource_handlers_stop_continuation(handler: str) -> None:
    query = 'statement.executeQuery("Q"+request.getHeader("id"));'
    code = snippet(f"try (statement) {{ {query} }} {handler} {query}")
    result = scan_snippet(code)
    assert len(result.findings) == 1
    (diagnostic,) = result.diagnostics
    assert diagnostic.code == "UNSUPPORTED_FLOW"
    assert diagnostic.location and diagnostic.location.start_column == code.index(handler) + 1


@pytest.mark.parametrize("stop", ["return;", "throw new RuntimeException();", "if (flag) return;"])
def test_nested_early_stop_reaches_method(stop: str) -> None:
    result = scan_snippet(
        snippet(
            f"try (statement) {{ {{ {stop} }} }} "
            'statement.executeQuery("Q"+request.getHeader("id"));'
        )
    )
    assert not result.findings
    assert bool(result.diagnostics) == stop.startswith("if")


def test_nested_scope_budget() -> None:
    result = scan_snippet(snippet("{" * 100 + "}" * 100))
    assert [d.code for d in result.diagnostics] == ["SCOPE_LIMIT"]


def test_block_field_assignment_is_outside_local_flow() -> None:
    code = (
        "class D {String q; void f(Statement s, HttpServletRequest r) {"
        '{ q = "Q"+r.getHeader("id"); } s.executeQuery(q); } }'
    )
    assert not scan_snippet(code).findings


def test_conditional_fixture_evidence() -> None:
    result = scan_path(ROOT / "fixtures/java-conditionals")
    assert result.summary.files_analyzed == 2
    (finding,) = result.findings
    assert finding.location.path == "ConditionalQuery.java"
    assert finding.evidence.source.start_line == 9
    assert finding.evidence.sink.start_line == 10
    assert finding.evidence_level == "heuristic_candidate"
    assert [d.code for d in result.diagnostics] == ["BRANCH_VALUE_DIVERGENCE"]


QUERY_FROM_INPUT = 'statement.executeQuery("Q"+request.getParameter("id"));'
QUERY_FROM_LOCAL = 'statement.executeQuery("Q"+id);'


@pytest.mark.parametrize(
    ("body", "count", "diagnostics"),
    [
        (f"if (false) {QUERY_FROM_INPUT}", 0, []),
        (f"if (true) {{}} else {QUERY_FROM_INPUT}", 0, []),
        (f"if (false) {{}} else {QUERY_FROM_INPUT}", 1, []),
        (f"boolean off=false; if (/* disabled */ (off)) {QUERY_FROM_INPUT}", 0, []),
        (f"if (flag) {{ if (flag) {{}} else {QUERY_FROM_INPUT} }}", 0, []),
        (f"if (flag) {{}} else return; if (flag) {QUERY_FROM_INPUT}", 1, []),
        (f"if (flag) {{}} else return; if (flag) {{}} else {QUERY_FROM_INPUT}", 0, []),
        (f"if (flag) return; else throw new RuntimeException(); {QUERY_FROM_INPUT}", 0, []),
        (f"if (flag) ; else ; {QUERY_FROM_INPUT}", 1, []),
        (
            f"if (flag) while (other) {{}} else {QUERY_FROM_INPUT} {QUERY_FROM_INPUT}",
            1,
            ["UNSUPPORTED_FLOW"],
        ),
        (
            f'String id=request.getParameter("id"); if (flag) {{}} else {{}} {QUERY_FROM_LOCAL}',
            1,
            [],
        ),
        (
            f'String id=request.getParameter("id"); if (flag) id="fixed"; {QUERY_FROM_LOCAL}',
            0,
            ["BRANCH_VALUE_DIVERGENCE"],
        ),
        (
            f'String id="fixed"; if (flag) id=request.getParameter("id"); else return; '
            f"{QUERY_FROM_LOCAL}",
            1,
            [],
        ),
        (f"if (flag) flag=false; if (flag) {QUERY_FROM_INPUT}", 0, []),
    ],
)
def test_conditional_flow(body: str, count: int, diagnostics: list[str]) -> None:
    result = scan_snippet(snippet(body, f"{PARAMS}, boolean flag, boolean other"))
    assert result.summary.errors == 0
    assert len(result.findings) == count
    assert [diagnostic.code for diagnostic in result.diagnostics] == diagnostics


def test_conditional_budget() -> None:
    result = scan_snippet(snippet("if (flag) {}" * 65, f"{PARAMS}, boolean flag"))
    assert [d.code for d in result.diagnostics] == ["BRANCH_LIMIT"]


@pytest.mark.parametrize(
    ("language_filter", "selected_file"), [("python", "demo.py"), ("typescript", "demo.mts")]
)
def test_mixed_directory_and_explicit_language(
    tmp_path: Path, language_filter: str, selected_file: str
) -> None:
    (tmp_path / "venv").mkdir()
    (tmp_path / "venv" / "dependency.py").write_text("broken(")
    (tmp_path / ".next").mkdir()
    (tmp_path / ".next" / "generated.js").write_text("broken(")
    (tmp_path / "demo.java").write_bytes((ROOT / "fixtures/java/Vulnerable.java").read_bytes())
    (tmp_path / "demo.py").write_bytes((ROOT / "fixtures/python/concatenated.py").read_bytes())
    for language, extension, fixture in [
        ("javascript", ".mjs", "concatenated.js"),
        ("typescript", ".mts", "concatenated.ts"),
    ]:
        code = (ROOT / "fixtures" / language / fixture).read_bytes()
        (tmp_path / f"demo{extension}").write_bytes(code)
    result = scan_path(tmp_path)
    assert (result.summary.files_analyzed, result.summary.findings, result.summary.errors) == (
        4,
        4,
        0,
    )
    assert result.coverage.languages_detected == ["java", "javascript", "python", "typescript"]
    assert result.coverage.supported_checks == ["CWE-22", "CWE-89"]
    assert "CWE-22" not in result.coverage.unsupported_checks
    assert {f.location.path for f in result.findings} == {
        "demo.py",
        "demo.java",
        "demo.mjs",
        "demo.mts",
    }
    assert sum("process.argv" in text for text in result.coverage.limitations) == 1
    assert any("sqlite3" in text for text in result.coverage.limitations)
    assert any("Flask request.args" in text for text in result.coverage.limitations)
    assert any("JDBC" in text or "Java" in text for text in result.coverage.limitations)
    cli = subprocess.run(
        ["flowrune", "scan", str(tmp_path), "--language", language_filter, "--format", "json"],
        capture_output=True,
        text=True,
    )
    assert cli.returncode == 1
    selected = ScanResult.model_validate_json(cli.stdout)
    assert selected.summary.files_analyzed == selected.summary.files_discovered == 1
    assert selected.coverage.languages_detected == [language_filter]
    assert not any("Java" in note for note in selected.coverage.limitations)
    assert selected.findings == [f for f in result.findings if f.location.path == selected_file]
    mismatch = scan_path(tmp_path / "demo.py", language_filter="java")
    assert mismatch.summary.errors == 1
    assert "LANGUAGE_MISMATCH" in [item.code for item in mismatch.diagnostics]
