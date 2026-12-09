"""Opaque module-level from-imports must never manufacture API provenance."""

import sys
from pathlib import Path

import pytest
from flowrune.models import Location
from flowrune.python_sql import PythonAnalysis
from flowrune.registry import PYTHON_PATH, PYTHON_SQL

SETUP = "from flask import Flask, request\nimport sqlite3\n"
BODY = (
    "app = Flask(__name__)\n"
    '@app.get("/lookup")\n'
    "def lookup():\n"
    '    db = sqlite3.connect(":memory:")\n'
    '    café = request.args["é"]\n'
    '    query = "SELECT " + café\n'
    "    db.execute(query)\n"
    '    open(file="résumés/" + café, encoding="utf-8")\n'
)
IMPORTS = [
    "from urllib.error import URLError",
    "from xml.sax.saxutils import quoteattr",
    "from flask import Blueprint",
    "from helpers import first, second",
    "from helpers import (first, second,)",
    "from helpers import (\n    first,\n    second,\n)",
    "from .helpers import first",
    "from ..helpers import (first, second)",
    "from . import first, second",
]


def analyze(code: str) -> PythonAnalysis:
    analysis = PythonAnalysis(code.encode(), "imports.py")
    analysis.analyze()
    return analysis


def span(code: str, line: int, expression: str) -> Location:
    source = code.splitlines()[line - 1].encode()
    start = source.index(expression.encode()) + 1
    return Location(
        path="imports.py",
        start_line=line,
        end_line=line,
        start_column=start,
        end_column=start + len(expression.encode()),
    )


@pytest.mark.parametrize("statement", IMPORTS)
def test_imports_preserve_both_flows_exact_byte_spans_and_identity(statement: str) -> None:
    prefix = statement + "\n"
    code = prefix + SETUP + BODY
    analysis = analyze(code)
    assert not analysis.diagnostics
    sql, path = analysis.findings
    assert [sql.rule_id, path.rule_id] == [PYTHON_SQL.id, PYTHON_PATH.id]
    offset = prefix.count("\n")
    source = span(code, offset + 7, 'request.args["é"]')
    assignment = span(code, offset + 7, "café")
    assert [(step.kind, step.location) for step in sql.evidence.flow] == [
        ("source", source),
        ("assignment", assignment),
        ("concatenation", span(code, offset + 8, '"SELECT " + café')),
        ("assignment", span(code, offset + 8, "query")),
        ("sink", span(code, offset + 9, "db.execute(query)")),
    ]
    assert [(step.kind, step.location) for step in path.evidence.flow] == [
        ("source", source),
        ("assignment", assignment),
        ("concatenation", span(code, offset + 10, '"résumés/" + café')),
        ("sink", span(code, offset + 10, 'open(file="résumés/" + café, encoding="utf-8")')),
    ]
    assert sql.evidence.source == path.evidence.source == source
    assert sql.evidence.sink == sql.location
    assert path.evidence.sink == path.location
    assert analysis.findings == analyze(code).findings
    # Equal line counts isolate import handling from source-location shifts.
    assert analysis.findings == analyze("\n" * offset + SETUP + BODY).findings


@pytest.mark.parametrize("statement", IMPORTS)
def test_imports_preserve_fixed_path_and_parameter_binding_hard_negatives(statement: str) -> None:
    code = (
        statement
        + "\n"
        + SETUP
        + BODY.replace('query = "SELECT " + café', 'query = "SELECT ?"')
        .replace("db.execute(query)", "db.execute(query, (café,))")
        .replace('"résumés/" + café', '"reports/summary.txt"')
    )
    analysis = analyze(code)
    assert analysis.findings == analysis.diagnostics == []


@pytest.mark.parametrize(
    ("setup", "statement", "sink"),
    [
        (
            'db = sqlite3.connect(":memory:")',
            "from helpers import db",
            'db.execute("SELECT " + input())',
        ),
        (
            'db = sqlite3.connect(":memory:")\ncur = db.cursor()',
            "from helpers import (other, cur)",
            'cur.execute("SELECT " + input())',
        ),
        (
            'db = sqlite3.connect(":memory:")\nvalue = input()',
            "from .helpers import value",
            'db.execute("SELECT " + value)',
        ),
        (
            'db = sqlite3.connect(":memory:")\nquery = "SELECT " + input()',
            "from ..helpers import (query, other)",
            "db.execute(query)",
        ),
    ],
)
def test_import_rebinding_clears_tracked_values(setup: str, statement: str, sink: str) -> None:
    analysis = analyze("import sqlite3\n" + setup + "\n" + statement + "\n" + sink)
    assert not analysis.findings
    if analysis.diagnostics:
        assert [item.code for item in analysis.diagnostics] == ["UNSUPPORTED_FLOW"]
        assert analysis.diagnostics[0].location is not None
        assert analysis.diagnostics[0].location.start_line > len(setup.splitlines()) + 2


def test_import_rebinding_clears_flask_application() -> None:
    code = SETUP + BODY.replace(
        '@app.get("/lookup")', 'from helpers import app\n@app.get("/lookup")'
    )
    analysis = analyze(code)
    assert not analysis.findings
    assert [item.code for item in analysis.diagnostics] == ["UNSUPPORTED_FLOW"]
    assert analysis.diagnostics[0].location is not None
    assert analysis.diagnostics[0].location.start_line == 5


@pytest.mark.parametrize("name", ["input", "sqlite3", "request", "Flask", "open"])
@pytest.mark.parametrize(
    "statement",
    [
        "from helpers import {name}",
        "from helpers import other as {name}",
        "from helpers import other, {name}",
        "from helpers import (other, target as {name})",
        "import helper as {name}",
        "import helper, other as {name}",
    ],
)
@pytest.mark.parametrize("after", [False, True])
def test_lexical_shadowing_before_and_after_function_has_no_false_evidence(
    name: str, statement: str, after: bool
) -> None:
    binding = statement.format(name=name) + "\n"
    body = BODY if name != "open" else BODY.replace("    db.execute(query)\n", "")
    code = SETUP + (body + binding if after else binding + body)
    analysis = analyze(code)
    assert not analysis.findings
    assert analysis.diagnostics
    if name != "open":
        assert [item.code for item in analysis.diagnostics] == ["UNRESOLVED_BINDING"]


@pytest.mark.parametrize("after", [False, True])
def test_opaque_open_binding_blocks_only_filesystem_evidence(after: bool) -> None:
    binding = "from helpers import other, open\n"
    code = SETUP + (BODY + binding if after else binding + BODY)
    baseline = analyze(SETUP + BODY)
    analysis = analyze(code)
    (sql,) = analysis.findings
    assert sql.rule_id == PYTHON_SQL.id
    assert sql.fingerprint == baseline.findings[0].fingerprint
    assert [item.code for item in analysis.diagnostics] == ["UNSUPPORTED_FLOW"]
    assert "unshadowed builtin open" in analysis.diagnostics[0].message


@pytest.mark.parametrize(
    ("prefix", "body"),
    [
        ("from flask import request as req", 'open(req.args["name"])'),
        ("from flask import Flask as App", "app = App(__name__)"),
        ("from sqlite3 import connect", 'db = connect(":memory:")'),
        ("from sqlite3 import connect", 'db = sqlite3.connect(":memory:")'),
        ("from helpers import request", 'open(request.args["name"])'),
        ("from helpers import Flask", "app = Flask(__name__)"),
        ("from .flask import request", 'open(request.args["name"])'),
        ("from flask import request, Blueprint", 'open(request.args["name"])'),
        ("from flask import Flask, Blueprint", "app = Flask(__name__)"),
        ("from .flask import Flask, request", "app = Flask(__name__)"),
    ],
)
def test_nonexact_api_imports_never_grant_provenance(prefix: str, body: str) -> None:
    analysis = analyze(prefix + "\ndef lookup():\n    " + body)
    assert not analysis.findings
    expected = "UNRESOLVED_BINDING" if prefix.startswith("from sqlite3 ") else "UNSUPPORTED_FLOW"
    assert [item.code for item in analysis.diagnostics] == [expected]


@pytest.mark.parametrize(
    ("prefix", "body", "late"),
    [
        ("import sqlite3\n", 'open(request.args["name"])', "from flask import request"),
        ("from flask import request\n", 'db = sqlite3.connect(":memory:")', "import sqlite3"),
        ("", "app = Flask(__name__)", "from flask import Flask"),
    ],
)
def test_late_exact_imports_do_not_retroactively_grant_provenance(
    prefix: str, body: str, late: str
) -> None:
    analysis = analyze(prefix + "def lookup():\n    " + body + "\n" + late)
    assert not analysis.findings
    assert [item.code for item in analysis.diagnostics] == ["UNSUPPORTED_FLOW"]


@pytest.mark.parametrize(
    "statement",
    [
        "from helpers import first as second",
        "from helpers import (first, second as third)",
        "from helpers import first.second",
        "import helpers, other",
        "if allowed:\n    pass",
        'with open("fixed.txt") as stream:\n    pass',
    ],
)
def test_retained_unsupported_statements_stop_before_later_flows(statement: str) -> None:
    analysis = analyze(statement + "\n" + SETUP + BODY)
    assert not analysis.findings
    assert [item.code for item in analysis.diagnostics] == ["UNSUPPORTED_FLOW"]
    assert analysis.diagnostics[0].location is not None
    assert analysis.diagnostics[0].location.start_line == 1


@pytest.mark.parametrize("statement", ["from helpers import *", "from .helpers import *"])
def test_wildcard_imports_remain_unresolved(statement: str) -> None:
    analysis = analyze(statement + "\n" + SETUP + BODY)
    assert not analysis.findings
    assert [item.code for item in analysis.diagnostics] == ["UNRESOLVED_BINDING"]


@pytest.mark.parametrize(
    "statement",
    ["from helpers import first", "from flask import request", "import sqlite3"],
)
def test_function_local_imports_remain_unsupported(statement: str) -> None:
    code = SETUP + BODY.replace(
        '    db = sqlite3.connect(":memory:")',
        "    " + statement + '\n    db = sqlite3.connect(":memory:")',
    )
    analysis = analyze(code)
    assert not analysis.findings
    expected = (
        "UNSUPPORTED_FLOW" if statement == "from helpers import first" else "UNRESOLVED_BINDING"
    )
    assert [item.code for item in analysis.diagnostics] == [expected]


def test_syntax_errors_remain_explicit() -> None:
    analysis = analyze("from helpers import (\n" + SETUP + BODY)
    assert not analysis.findings
    assert [(item.code, item.level) for item in analysis.diagnostics] == [("PARSE_ERROR", "error")]


def test_imports_are_not_executed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    marker = tmp_path / "executed"
    module = "flowrune_import_marker"
    (tmp_path / f"{module}.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).touch()\nsentinel = 1\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    analysis = analyze(f"from {module} import sentinel\n" + SETUP + BODY)
    assert not marker.exists()
    assert module not in sys.modules
    assert not analysis.diagnostics
    assert len(analysis.findings) == 2


def test_shared_adapter_versions_remain_experimental() -> None:
    assert PYTHON_SQL.version == "0.4.0"
    assert PYTHON_PATH.version == "0.3.0"
    assert PYTHON_SQL.maturity == PYTHON_PATH.maturity == "experimental"
