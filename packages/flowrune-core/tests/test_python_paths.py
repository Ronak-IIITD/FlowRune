"""Parser-only CWE-22 regressions: submitted Python is never imported or executed."""

from pathlib import Path
from textwrap import indent

import pytest
from flowrune.models import Location, ScanResult
from flowrune.registry import PYTHON_SQL, RULES
from flowrune.scanner import scan_path, scan_snippet

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures/flask-paths"
RULE_ID = "python.filesystem.untrusted-read-path"


def scan_body(body: str, parameters: str = "") -> ScanResult:
    return scan_snippet(
        f"from flask import request\ndef example({parameters}):\n{indent(body, '    ')}\n",
        language="python",
    )


def excerpt(code: str, location: Location) -> str:
    assert location.start_line == location.end_line
    line = code.splitlines()[location.start_line - 1].encode()
    return line[location.start_column - 1 : location.end_column - 1].decode()


def test_fixture_rule_contract_and_real_flow() -> None:
    result = scan_path(FIXTURES / "untrusted_read.py")
    assert not result.diagnostics
    (finding,) = result.findings
    rule = RULES[RULE_ID]
    assert finding.rule_id == finding.detectors[0].id == RULE_ID
    assert finding.detectors[0].version == rule.version == "0.3.0"
    assert finding.cwe == ["CWE-22"]
    assert finding.title == "Potential path traversal in file read"
    assert (finding.severity, finding.confidence) == ("high", "medium")
    assert finding.evidence_level == "heuristic_candidate"
    assert finding.analysis_completeness == "partial"
    assert finding.references == ["https://cwe.mitre.org/data/definitions/22.html"]
    assert "fixed server-owned file paths" in finding.guidance
    assert [
        (step.kind, step.symbol, step.location.start_line) for step in finding.evidence.flow
    ] == [
        ("source", "flask.request.args.get", 7),
        ("assignment", "name", 7),
        ("concatenation", "+", 8),
        ("assignment", "path", 8),
        ("sink", "builtins.open", 9),
    ]
    assert finding.evidence.source == finding.evidence.flow[0].location
    assert finding.evidence.sink == finding.location
    assert any("Flask request context" in note for note in finding.evidence.uncertainties)


@pytest.mark.parametrize("mode", ["", ", 'r'", ', "rt"', ", 'rb'", ", mode='r'"])
@pytest.mark.parametrize(
    "path",
    [
        'request.args["name"]',
        'request.args.get("name", "")',
        '("reports/" + request.args["name"])',
        "f\"reports/{request.args['name']}\"",
    ],
)
def test_supported_read_modes_and_path_expressions(path: str, mode: str) -> None:
    result = scan_body(f"open({path}{mode})")
    assert not result.diagnostics
    (finding,) = result.findings
    assert finding.rule_id == RULE_ID
    assert finding.evidence.flow[-1].symbol == "builtins.open"


@pytest.mark.parametrize(
    "body",
    [
        'open("reports/summary.txt")',
        'name = request.args["name"]\nopen("reports/summary.txt")',
        'path = request.args["name"]\npath = "reports/summary.txt"\nopen(path)',
        'path = request.args["name"]\nreturn path',
        "open(input())",
        'open("reports/" + input())',
        '# open(request.args["name"])\n"open(request.args[\'name\'])"',
        'return\nopen(request.args["name"])',
    ],
)
def test_fixed_paths_irrelevant_text_and_non_flask_sources_are_not_findings(body: str) -> None:
    result = scan_body(body)
    assert not result.findings and not result.diagnostics


@pytest.mark.parametrize("fixture", ["fixed_read.py", "hard_negatives.py"])
def test_safe_fixtures(fixture: str) -> None:
    result = scan_path(FIXTURES / fixture)
    assert not result.findings and not result.diagnostics


@pytest.mark.parametrize(
    "body",
    [
        'open(request.args["name"], "w")',
        'open(request.args["name"], "r+")',
        'open(request.args["name"], "br")',
        'open(request.args["name"], "R")',
        'open(request.args["name"], r"r")',
        'open(request.args["name"], "\\x72")',
        'open(request.args["name"], """r""")',
        'mode = "r"\nopen(request.args["name"], mode)',
        'open(*request.args["name"])',
        "open()",
        'other.open(request.args["name"])',
        'import builtins\nbuiltins.open(request.args["name"])',
        'with open(request.args["name"]) as stream:\n    pass',
        'path = request.args["name"]\nif allowed:\n    open(path)',
        'path = request.args["name"]\nPath(path).read_text()',
    ],
)
def test_unmodeled_signatures_and_flows_diagnose_without_findings(body: str) -> None:
    result = scan_body(body)
    assert result.findings == []
    assert [item.code for item in result.diagnostics] == ["UNSUPPORTED_FLOW"]
    assert result.diagnostics[0].location is not None


@pytest.mark.parametrize(
    "arguments",
    [
        "file=path",
        'file=path, mode="r"',
        'mode="rt", file=path',
        'path, encoding="utf-8"',
        'path, "r", encoding="utf-8"',
        'path, mode="rt", encoding="ascii"',
        'encoding="utf-8", file=path, mode="r"',
    ],
)
@pytest.mark.parametrize("path", ['request.args["name"]', '"reports/summary.txt"'])
def test_keyword_paths_and_text_encodings(arguments: str, path: str) -> None:
    code = f"from flask import request\ndef example():\n    path = {path}\n    open({arguments})\n"
    result = scan_snippet(code, language="python")
    assert not result.diagnostics
    if path.startswith('"'):
        assert not result.findings
    else:
        (finding,) = result.findings
        assert finding.rule_id == RULE_ID
        assert excerpt(code, finding.location) == f"open({arguments})"
        assert excerpt(code, finding.evidence.source) == path
        assert finding.evidence.flow[-1].symbol == "builtins.open"
        assert finding == scan_snippet(code, language="python").findings[0]


@pytest.mark.parametrize(
    "arguments",
    [
        "file=path, encoding=codec",
        'file=path, encoding=f"{path}"',
        "file=path, encoding=get_encoding()",
        'file=path, encoding=b"utf-8"',
        'file=path, mode="rb", encoding="utf-8"',
        'path, "rb", encoding="utf-8"',
        "path, file=path",
        'path, "r", mode="r"',
        'file=path, mode="w"',
        "file=path, buffering=1",
        'path, "r", 1',
        'encoding="utf-8"',
        "**options",
        "file=path, **options",
        '*paths, encoding="utf-8"',
        "path, mode=read_mode",
        "path, encoding=None",
        'path, encoding="utf-8", encoding="ascii"',
    ],
)
def test_unsupported_keyword_signatures_stop_the_path(arguments: str) -> None:
    result = scan_body(f'path = request.args["name"]\nopen({arguments})\nopen(path)')
    assert not result.findings
    assert [item.code for item in result.diagnostics] == ["UNSUPPORTED_FLOW"]


def test_keyword_calls_still_require_builtin_open() -> None:
    result = scan_body('open(file=request.args["name"], encoding="utf-8")', "open")
    assert not result.findings
    assert [item.code for item in result.diagnostics] == ["UNSUPPORTED_FLOW"]


def test_safe_fixed_selection_is_explicitly_outside_flow_model() -> None:
    result = scan_path(FIXTURES / "fixed_selection.py")
    assert not result.findings
    assert [item.code for item in result.diagnostics] == ["UNSUPPORTED_FLOW"]


@pytest.mark.parametrize(
    "parameters",
    ["open", "open=None", "*open", "**open", "*, open", "open: object"],
)
def test_parameter_named_open_is_not_the_builtin(parameters: str) -> None:
    result = scan_body('open(request.args["name"])', parameters)
    assert not result.findings
    assert [item.code for item in result.diagnostics] == ["UNSUPPORTED_FLOW"]


@pytest.mark.parametrize(
    "binding",
    [
        'open = "replacement"',
        "import open",
        "import helper as open",
        "from helper import open",
        "from helper import reader as open",
        "def open(): pass",
        "class open: pass",
        "global open",
        'ｏｐｅｎ = "replacement"',
    ],
)
def test_local_bindings_even_after_use_never_become_builtin_evidence(binding: str) -> None:
    result = scan_body('open(request.args["name"])\n' + binding)
    assert not result.findings
    assert result.diagnostics


@pytest.mark.parametrize(
    "binding",
    [
        'open = "replacement"',
        "import open",
        "import helper as open",
        "from helper import open",
        "def open(): pass",
        "class open: pass",
        "def defaults(value=(open := other)): pass",
        "class Other((open := parent)): pass",
    ],
)
def test_module_bindings_after_function_are_not_builtin_open(binding: str) -> None:
    code = 'from flask import request\ndef example():\n    open(request.args["name"])\n' + binding
    result = scan_snippet(code, language="python")
    assert not result.findings
    assert result.diagnostics


@pytest.mark.parametrize(
    "binding",
    ['open = "replacement"', "def open(): pass"],
)
def test_module_binding_before_function_is_not_builtin_open(binding: str) -> None:
    code = f'from flask import request\n{binding}\ndef example():\n    open(request.args["name"])\n'
    result = scan_snippet(code, language="python")
    assert not result.findings
    assert result.diagnostics


def test_unrelated_function_local_open_does_not_shadow_builtin_in_sibling() -> None:
    code = (
        "from flask import request\ndef unrelated(open):\n    pass\n"
        'def example():\n    open(request.args["name"])\n'
    )
    result = scan_snippet(code, language="python")
    assert not result.diagnostics
    assert [finding.rule_id for finding in result.findings] == [RULE_ID]


def test_sql_rule_and_identity_survive_open_shadowing() -> None:
    base = (
        "from flask import request\nimport sqlite3\ndef example({parameters}):\n"
        '    db = sqlite3.connect(":memory:")\n'
        '    db.execute("SELECT " + request.args["name"])\n{binding}'
    )
    baseline = scan_snippet(base.format(parameters="", binding=""), language="python")
    (original,) = baseline.findings
    assert original.rule_id == PYTHON_SQL.id
    for parameters, binding in [
        ("open", ""),
        ("", '    open = "replacement"\n'),
        ("", 'open = "replacement"\n'),
        ("", "def open(): pass\n"),
    ]:
        result = scan_snippet(
            base.format(parameters=parameters, binding=binding), language="python"
        )
        assert result.findings == [original]
        assert not result.diagnostics


def test_both_rules_coexist_without_changing_sql_identity() -> None:
    body = (
        'db = sqlite3.connect(":memory:")\n'
        'name = request.args["name"]\n'
        'db.execute("SELECT " + name)\n'
    )
    setup = "from flask import request\nimport sqlite3\ndef example():\n"
    baseline = scan_snippet(setup + indent(body, "    "), language="python")
    result = scan_snippet(setup + indent(body + "open(name)\n", "    "), language="python")
    assert not result.diagnostics
    assert result.findings[0] == baseline.findings[0]
    assert [item.rule_id for item in result.findings] == [PYTHON_SQL.id, RULE_ID]


def test_only_real_first_source_witness_is_retained_for_mixed_expressions() -> None:
    # The existing SQL flow model keeps one witness, not a merged multisource trace.
    for expression in [
        'request.args["name"] + input()',
        "f\"{request.args['name']}{input()}\"",
    ]:
        result = scan_body(f"open({expression})")
        (finding,) = result.findings
        assert finding.evidence.flow[0].symbol == "flask.request.args"
        assert sum(step.kind == "source" for step in finding.evidence.flow) == 1
    for expression in [
        'input() + request.args["name"]',
        "f\"{input()}{request.args['name']}\"",
    ]:
        result = scan_body(f"open({expression})")
        assert not result.findings and not result.diagnostics


def test_context_shadowed_request_and_unsupported_sources_never_get_evidence() -> None:
    for code in [
        'from flask import request\nopen(request.args["name"])',
        'def example():\n    open(request.args["name"])',
        'from flask import request\ndef example(request):\n    open(request.args["name"])',
        'from flask import request\ndef example():\n    open(request.form["name"])',
    ]:
        result = scan_snippet(code, language="python")
        assert not result.findings
        assert result.diagnostics


def test_utf8_exact_spans_identity_occurrences_and_determinism() -> None:
    code = (
        "from flask import request\n"
        "def example():\n"
        '    café = request.args["é"]\n'
        '    open(f"résumés/{café}", "rt")\n'
        '    open(f"résumés/{café}", "rt")\n'
    )
    result = scan_snippet(code, language="python")
    assert not result.diagnostics
    first, second = result.findings
    assert first.fingerprint != second.fingerprint
    assert first.evidence.source.start_line == 3
    assert excerpt(code, first.evidence.source) == 'request.args["é"]'
    assert excerpt(code, first.location) == 'open(f"résumés/{café}", "rt")'
    assert excerpt(code, first.evidence.flow[1].location) == "café"
    assert excerpt(code, first.evidence.flow[2].location) == 'f"résumés/{café}"'
    assert result.findings == scan_snippet(code, language="python").findings
    assert first.evidence.model_dump()["sink"] == first.location.model_dump()


def test_invalid_source_remains_a_scan_failure() -> None:
    result = scan_body('open(request.args["name"])')  # Establish the positive control.
    assert len(result.findings) == 1
    broken = scan_snippet("from flask import request\ndef example(:", language="python")
    assert not broken.findings and broken.summary.errors == 1
    assert [item.code for item in broken.diagnostics] == ["PARSE_ERROR"]
