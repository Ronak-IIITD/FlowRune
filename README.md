# FlowRune

**Trace the risk. Secure the code.**

FlowRune traces untrusted input to risky operations in source code. It scans
Java, Python, JavaScript and TypeScript for selected SQL injection paths (CWE-89),
and Python for selected file-read path traversal paths (CWE-22). Findings show
source locations from input to the operation. The CLI and snippet API share a
versioned JSON contract.
Scans run offline and submitted code is never executed.

[Download v0.1.0](https://github.com/Ronak-IIITD/FlowRune/releases/tag/v0.1.0)
· [Release notes](CHANGELOG.md) · [Local installation](#try-a-local-build)

## Open the dashboard

From the repository root, run:

```sh
./start.sh
```

Open <http://127.0.0.1:3000>, select **Open workspace**, and sign in with the key
printed in the terminal that started FlowRune. Choose a language and select
**Try the vulnerable example**. Select a finding or trace step to highlight its source in the editor.
Open **Suggested fix** for rule-specific guidance and a copyable example for
SQL findings. Use **Ctrl+Enter**
(**Cmd+Enter** on macOS) to scan your own code. Load **Parameterized** to see the
clean result for the selected rule. The dashboard includes diagnostics, coverage
details, and JSON copy and export. **Coverage & methods** opens in a separate tab
from the workspace, leaving your draft in its original tab. Drafts are kept only
in memory. Stop both local servers with Ctrl+C.
The homepage model lab compares recorded results from the Juliet and MegaVul
Java research reports. The scanner does not use ML to generate findings.

In the development workspace, **Identify language** optionally suggests a
language for the current draft in your browser. It recognizes ten languages
and can abstain. Java, Python, JavaScript and TypeScript have experimental
scans. Go, C, C++, Rust, C# and PHP have identification only.
See [measurements and limitations](docs/evaluation/language-identification.md).

The launch script installs the locked API and web dependencies as needed.
It requires uv, Node.js 22 or later, and [Bun](https://bun.com/) 1.4.4 or later.
The dashboard toolchain is verified on Linux x64.

Each interactive launch generates a fresh workspace key. For a non-interactive
launch or when starting Next.js separately, set `FLOWRUNE_WORKSPACE_KEY` to a
private, random 32–256 byte value. The session expires after eight hours. A new
key invalidates previous sessions. Run the web app and scanner on loopback for
local use. For an HTTPS environment, set `FLOWRUNE_SECURE_COOKIES=1` to require
HTTPS for the session cookie.

The web scan proxy accepts one active request per signed session and two per
web process. Over a rolling minute it admits up to 30 requests per session and
120 per process. Authenticated JSON submissions count even if validation fails.
On a proxy limit, wait for the number of seconds in the HTTP 429
`Retry-After` header before retrying. These local limits reset on restart.
Direct calls to the private Python API bypass the proxy.

### Local pre-push checks

Enable this repository's hooks once per clone with `git config --local core.hooksPath .githooks`.
The pre-push hook checks the revisions being pushed. It checks formatting and lint
on changed source files, then checks types across the affected Python or web project.
The hook uses locked dependencies and tsrs for web types. GitHub still runs the full suite.

## Run locally

Install [uv](https://docs.astral.sh/uv/), then from this directory:

```sh
uv sync --locked --python 3.12
uv run flowrune --version
uv run flowrune doctor
uv run flowrune scan fixtures/javascript/concatenated.js
# Expected exit 1: a candidate at the SQLite prepare call.
uv run flowrune scan fixtures/typescript/parameterized.ts
# Expected exit 0: the prepared statement binds the argument separately.
uv run flowrune rules list --language python
uv run flowrune scan fixtures/python/concatenated.py
# Expected exit 1: one candidate at the SQLite execute call on line 8.
uv run flowrune scan fixtures/python/parameterized.py
# Expected exit 0: the constant query binds the value separately.
uv run flowrune rules list --language java
uv run flowrune scan fixtures/java/Vulnerable.java
# Expected exit 1: one experimental CWE-89 candidate at line 8.
uv run flowrune scan fixtures/java/Safe.java
# Expected exit 0: no supported findings; coverage remains partial.
uv run flowrune scan fixtures/java --format json --output flowrune-results.json
```

The initial supported OS is Linux. Python 3.11–3.14 is supported by the package;
the test suite runs on all four versions in CI.
The Java source need not compile or have
dependencies installed, but must be syntactically valid Java (wrap a bare snippet
in a class and method). No Java runtime is required.

```python
from pathlib import Path
from flowrune.scanner import scan_path, scan_snippet

result = scan_path(Path("fixtures/java"))
print(result.model_dump_json(indent=2))
```

`scan_snippet(source, language="typescript")` analyzes source in memory. The
default language is Java. Directory scans identify language by extension.
Use `--language java`, `python`, `javascript` or `typescript` to narrow the scan.
JavaScript extensions are `.js`, `.jsx` and `.mjs`. TypeScript extensions are
`.ts`, `.tsx` and `.mts`. ML vulnerability inference is disabled. Repository
download remains on the roadmap.

## Local snippet API

Start the optional FastAPI service on Linux, then open its interactive documentation
at <http://127.0.0.1:8000/docs>.

```sh
uv run --locked --extra api uvicorn flowrune_api.app:app --host 127.0.0.1 --port 8000 --no-access-log
```

In another terminal, send the same fixture through the API.

```sh
uv run python -c 'import json, pathlib; print(json.dumps({"language":"java","code":pathlib.Path("fixtures/java/Vulnerable.java").read_text()}))' |
  curl --fail-with-body -sS -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:8000/api/v1/scans/snippet
```

The response includes one finding at line 8 of `snippet.java`. Syntax errors appear
in the scan's diagnostics with HTTP 200. Invalid submissions receive a structured
HTTP error with a request ID. The service accepts 64 KiB of UTF-8 source and up to
256 KiB of JSON per request, with two simultaneous submissions per server process.
Each scan runs in a disposable subprocess with CPU, memory and wall-time limits.
The API accepts at most 2 MiB of worker output. When its HTTP client
disconnects, it stops and reaps the worker before releasing the scan slot.
Scan responses include
`Cache-Control: no-store`, and the service keeps source and results in memory for
the request. Health, version, capabilities and model status are available under
`/api/v1/`.

## Detection and limits

The experimental **Java** rule recognizes `HttpServletRequest` / `ServletRequest`
`getParameter` and `getHeader` sources, local declarations, assignments, `+`, `+=`,
parentheses, and aliases of **values** inside a method. Sinks are
explicitly typed `Statement.executeQuery/executeUpdate/execute/addBatch` and
`Connection.prepareStatement/prepareCall`. A tainted concatenated query at a
recognized sink raises a high-severity, medium-confidence `heuristic_candidate`.
Each finding includes source, assignments, concatenation, and sink locations.
Constant templates with `PreparedStatement` bindings do not trigger this rule;
concatenating untrusted input before `prepareStatement` can still trigger it.

Java types are syntactic hints: imports, inheritance, dispatch, aliases of API
receivers, fields, framework wrappers, string builders, sanitizers and calls across
methods are unresolved. The rule follows nested blocks and the normal path through try-with-resources
initializers and bodies. It recognizes explicitly declared JDBC resources and
previously declared resource variables. To try both JDBC cases locally, run
`.venv/bin/flowrune scan fixtures/jdbc-resources`. The query in `ResourceQuery.java`
produces one candidate at line 10. The bound parameter example produces zero.

Simple `if` conditions support boolean literals, explicitly typed boolean local variables
and parameters, and parentheses around them. The scanner visits only the reachable arm for a
known condition and analyzes unknown conditions with separate local values in each arm.
When both arms continue, differing tainted values are dropped with a
`BRANCH_VALUE_DIVERGENCE` diagnostic. If one arm returns or throws, the continuing arm's
values carry forward. Try `.venv/bin/flowrune scan fixtures/java-conditionals` to compare
a finding inside a branch with an example whose input and JDBC call are in opposite branches.

Complex conditions, loops, plain `try` statements, and exception handlers stop analysis
on the affected path with a diagnostic. Resource closure and exceptional paths are outside
the model. Unknown expression
and call propagation is reported where tainted arguments are observed. No complete
control-flow or symbol graph is claimed. Dead comments and unused strings are not
SQL evidence. Methods are analyzed regardless of whole-program reachability.

The experimental **Python** rule follows built-in `input()` and selected Flask
query parameters through local assignments and string `+` into `execute()`
on a local SQLite connection or cursor. The adapter models an unaliased
`import sqlite3` and a connection created with `sqlite3.connect("literal database name")`
in the same straight-line scope as the sink. Cursors created with `db.cursor()`
in that scope also work.

Module-level named, unaliased `from ... import ...` statements may bind opaque
values without stopping an otherwise supported flow. Imported names invalidate
tracked values with the same name; they do not establish Flask or SQLite
provenance. Dotted and relative modules and multiple or parenthesized names are
accepted. Generic aliases, wildcard imports and function-local imports remain
unsupported; protected-name shadowing still blocks ambiguous evidence.
Imports are parsed as source text, never executed.

For Flask, the scanner resolves a module-level `from flask import request` and
tracks `request.args["key"]` and `request.args.get("key")` inside a top-level
function, including a positional string default. It recognizes a single `@app.get("/path")` or
`@app.route("/path")` on a function when the module constructs that app with
`Flask(__name__)` or a literal string. Other request attributes, typed conversion,
branches and cross-function flow remain outside the rule. Consult the
diagnostics when an unsupported statement ends the modeled path. Flask itself
is unnecessary for scanning. [Flask request data](https://flask.palletsprojects.com/en/stable/quickstart/#accessing-request-data)

Scan `fixtures/flask-sqlite` for a comparison between a concatenated query
and a constant query that binds the same value separately.
[SQLite parameter binding guide](https://docs.python.org/3/library/sqlite3.html#how-to-use-placeholders-to-bind-values-in-sql-queries).

The experimental **JavaScript and TypeScript** rules share a Node.js SQLite
model. They follow `process.argv[2]` and later literal indexes through top-level
`const` bindings and string `+` into `prepare()` or `exec()` on a directly
constructed `DatabaseSync` from a named `node:sqlite` import. Constant prepared
queries can bind positional values separately. Check the diagnostics when an
unsupported statement ends the modeled path. Coverage is limited to straight-line
module code, with web request sources, CommonJS, receiver aliases and functions
outside this slice. [Node.js SQLite reference](https://nodejs.org/download/release/v24.11.1/docs/api/sqlite.html)

Python f-strings and untagged JavaScript/TypeScript template literals also carry
modeled string input into SQL text. Every embedded expression must resolve to
a known string under the existing local-flow model. Python conversion flags
(`!s`, `!r`, `!a`), format specifications, debug fields (`{value=}`), tagged
templates and non-string or unresolved substitutions stop the path with a diagnostic.
Constant templates and interpolated values passed separately as bound parameters
do not trigger a finding. Binding other values does not make an interpolated SQL
template safe. The trace records string assembly as a `concatenation` step labeled
`f-string` or `template literal`, retaining one actual source path when several
inputs contribute. It never evaluates embedded expressions at runtime.
[Python f-string semantics](https://docs.python.org/3/reference/lexical_analysis.html#f-strings) ·
[ECMAScript template literal semantics](https://tc39.es/ecma262/multipage/ecmascript-language-expressions.html#sec-template-literals-runtime-semantics-evaluation)

Run `uv run flowrune scan fixtures/sql-interpolation --format json` to compare
the three interpolated queries with their parameterized counterparts. Expected:
three experimental candidates across six files, exit status 1.

The experimental **Python path traversal** rule traces modeled Flask query
parameters through local assignments and supported string assembly into the
positional or `file=` path argument of an unshadowed built-in `open()` with its
default read mode or an exact, unprefixed `r`, `rt`, or `rb` string literal as the second
argument or `mode=`. Text reads also accept a literal string `encoding=` keyword.
Duplicate arguments, dynamic encodings, binary mode with an encoding, and other
`open()` options stop analysis with a diagnostic. It reports a candidate, not proof
that a file can be accessed. Map approved IDs to fixed paths owned by the application instead of
building paths from request strings. Fixed paths
do not trigger the rule. Branches, general allowlist inference, `pathlib`,
context managers, `os.path.join`, and writes are outside this first slice.
String assembly keeps one input trace, so a mixed expression that retains
interactive `input()` instead of a Flask argument is not reported by this rule.
Run `uv run --locked flowrune scan fixtures/flask-paths --format json` to
compare a request-derived path with fixed paths and hard negatives. Expected:
one CWE-22 candidate across four files, exit status 1. To view the same trace
in the dashboard, select Python and paste `fixtures/flask-paths/untrusted_read.py`
as source text. The fixtures are for static scanning only; do not run them.

All results declare **partial coverage**. No findings does not certify security.
Coverage outside the documented cases remains on the roadmap. No rule is
externally validated or ready for production assurance.

Discovery skips `.git`, `.next`, `.venv`, `venv`, `__pycache__`, `node_modules`, `vendor`, `dist`, `build`, and
`target`; `--exclude 'relative/glob/*'` adds repeatable root-relative exclusions.
Symlinks are skipped. Inputs are bounded to 2 MiB per file, 20 MiB total, 2,000
source files, 20,000 discovered entries, a 120-second scan budget, a 500 ms native
parse budget per file and 100,000 AST nodes. The Java adapter also caps analysis at
32 nested scope levels, 64 visited conditionals per method and 128 expression levels. Skips and limits produce diagnostics. These are initial engineering caps, not benchmarked
service guarantees. Discovery is designed for local trees, not hostile concurrently
mutating filesystems. ZIP uploads and public hosting are not implemented.

## CLI policy and result contract

Exit codes: `0` no policy-violating findings, `1` findings meet policy, `2` invalid
input or analysis error, `3` partial scan with `--fail-on-partial`. Errors take
precedence over strict partial coverage, then findings. Default policy is
`--fail-on high --min-confidence medium`. `--fail-on none` disables finding-based
failure. Confidence controls exit policy, not report visibility. `--min-confidence
high` does not fail on the current medium-confidence candidates. YAML configuration
is not loaded yet; supported options are listed by `flowrune scan --help`.

`--output` replaces an ordinary report file, but rejects destinations that could
overwrite source. Symlink and hardlinked destinations are refused. Directory scans
also reject source-file destinations inside the scan root, including excluded files.
Choose a separate, single-link report file; a refused destination returns exit `2`.

`flowrune rules list --language python` returns a JSON array of rules. Languages
with one registered rule still return the original single JSON object.

[JSON Schema](schemas/scan-result.schema.json) is generated from Pydantic models.
Paths are relative to the scanned directory (a file scan uses its basename).
Lines and columns are one-based; columns count **UTF-8 bytes** and end positions
are exclusive, matching Tree-sitter. Consumers must convert byte columns for
UTF-16 editors. Java fingerprints hash rule, relative path, method signature, sink text
and duplicate occurrence; identical inputs under different roots produce the
same findings. Scan IDs and timings are intentionally volatile. Editing sink or
method text can change fingerprints; no semantic baseline matching is promised.
Evidence stores locations and symbol names, not copied SQL or request values.

## SARIF export

```sh
uv run --locked flowrune scan fixtures/java --format sarif --output flowrune.sarif
```

SARIF 2.1.0 includes rule metadata, stable FlowRune fingerprints, the source-to-sink
trace, scan diagnostics and coverage. Findings appear as SARIF warnings, with FlowRune
severity, confidence and evidence level recorded separately. Locations use whole lines.
JSON retains the exact UTF-8 byte columns. The CLI applies the same exit codes in all
formats. Use `--fail-on none` for an informational check that still fails on scan errors.
Legacy SARIF automation IDs containing `cwe89` stay stable for existing uploads;
use rule metadata and report coverage to see which CWEs are checked.

Paths are relative to the scan root. For GitHub code scanning, run from the checkout
and scan `.` so paths match the repository. The package CI job publishes a sample
SARIF artifact after validation against the checksum-pinned OASIS schema. Uploading
alerts requires GitHub code scanning access for the target repository.
See [GitHub's SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support).

## Upgrading from TraceWard

Run `uv sync --locked` in the updated checkout. The distribution is now
`flowrune-core`; use `flowrune` and `flowrune-ml` for commands and
`flowrune`, `flowrune_api` and `flowrune_ml` for Python imports. The old command
names still work as aliases. `FLOWRUNE_WORKSPACE_KEY`, `FLOWRUNE_SECURE_COOKIES`
and `FLOWRUNE_API_URL` take precedence over their `TRACEWARD_` equivalents.

New reports identify the scanner as FlowRune. The result schema still accepts
the old scanner name, and rule IDs and finding fingerprints are unchanged.
SARIF includes the new tool name; consumers that group alerts by tool name may
display it separately from earlier uploads.

## CI and release delivery

GitHub Actions runs on pull requests, pushes, manual dispatches and a weekly schedule.
Every supported Linux Python version (3.11 through 3.14) runs the core and API tests.
Each version must reach 90% combined line and branch coverage, including subprocesses.
JUnit and coverage XML reports are available as workflow artifacts for 14 days.
Separate jobs validate the workflow, check formatting and types, audit locked dependencies,
and install the wheel and source archive in fresh environments for CLI and HTTP smoke tests.
Those installs must agree on findings, coverage, and parse diagnostics. The HTTP checks
also verify that malformed and oversized submissions return structured errors without
echoing submitted code and that scan responses prohibit caching.

A pushed tag matching the package version, such as `v0.1.0`, stages a **draft GitHub
Release** after all jobs pass. The draft contains the tested wheel, source archive,
and SHA-256 checksums. A maintainer reviews the draft and the project's distribution
permissions before publication. Re-running a tag workflow can refresh a draft's assets.
The release job rejects changes to an already published release.

### Try a local build

Download the distributions artifact from the selected successful CI run.
Extract it into a new directory. With the wheel, source archive and
`SHA256SUMS` together, run the following on Linux.

```sh
sha256sum --check --strict SHA256SUMS
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python ./*.whl
.venv/bin/flowrune --version
tar -xzf flowrune_core-0.1.0.tar.gz
cd flowrune_core-0.1.0
./start.sh
```

Stop if a checksum fails. The wheel provides the CLI. The source archive
includes the private dashboard and needs the tools listed above. Keep the
previous build in a separate directory. To roll back, stop the dashboard
with Ctrl+C and launch the previous build from its own directory. Save any
drafts and reports you need before restarting.

## Verify

```sh
uv run --locked --extra api coverage erase
uv run --locked --extra api coverage run -m pytest -q
uv run --locked --extra api coverage report
uv audit --locked
uv run ruff check .
uv run ruff format --check .
uv run --extra api mypy packages/flowrune-core/src services/api/flowrune_api
uv build
```

Tests check vulnerable/safe fixtures, parser and Unicode byte spans, scope
isolation, branch limitations, reproducibility, committed schema consistency,
discovery, symlink/FIFO handling, size limits and installed CLI behavior. These
fixtures are regression tests, not independent accuracy measurements.

See [implementation status](docs/status.md), [coverage](docs/coverage.md),
[security policy](SECURITY.md), and [contribution notes](CONTRIBUTING.md).

### Detection reliability

Run the offline suite from the repository root with
`uv run --locked python -m scripts.datasets.detection_reliability`.
It parses the checked-in fixtures without executing them. Exit code 1 indicates
a regression. CI saves the JSON as `detection-reliability.json` in each Python
test report artifact.

The five experimental rules share 12 expected findings, 11 negative controls
and two cases where analysis is limited. The report counts these expectations
by rule. A pass requires the expected finding count, rule, CWE, source and sink
lines, and diagnostics. The two limited cases must preserve their warnings.
Four malformed inputs must fail parsing and are scored separately by language.
A passing run measures agreement with these development fixtures only.

The Python tests reuse the same expectations for installed CLI JSON and the
snippet API, check SARIF evidence and warnings, and require both positive and
negative controls for every registered rule. Add new fixture expectations in
`scripts/datasets/detection_reliability.py` and review any changed lines or
warnings against the source. Browser tests exercise the dashboard against
the running API, including the transition from limited analysis to a negative
control to a parse error.

## Offline ML research

The [Juliet Java CWE-89 workflow](docs/evaluation/juliet-java-cwe89.md) verifies
the official NIST archive, prepares a family-disjoint method corpus and trains
four offline baselines with reproducible JSON artifacts.

## Ownership and distribution

FlowRune is an independent solo-developed project. The earlier benchmark
description is unverified historical reference material. The implementation and
experiments here use their own versioned source and recorded corpus provenance.

## License

FlowRune’s original code and documentation are available under the
[MIT License](LICENSE). Keep the copyright and permission notice with copies.
The project owner owns the [lighthouse artwork](apps/web/public/images/lighthouse.webp)
and permits its redistribution with FlowRune.

Third-party materials retain their own terms. See the
[dashboard notices](apps/web/public/licenses/dashboard.txt) and
[evaluation data sources](docs/evaluation/data-sources.md).

To refresh the dashboard notices after a dependency update, run the following
from `apps/web` and review the resulting license and copyright changes.

```sh
bun install --frozen-lockfile --ignore-scripts
node notices.mjs --write
node notices.mjs
```

The check reads required npm dependencies recursively and includes the Geist
font notice. It excludes optional platform binaries, development tools and
code vendored inside packages. The local build installs dependencies separately.
Review additional obligations before redistributing a prebuilt dashboard,
container or dependency cache.

## Next milestones

Measure real-world Flask/Python detection, fix the largest measured gaps, add
bounded commit-pinned GitHub scanning, then prepare a beta. See the
[ordered exit gates](docs/status.md#next-milestones-in-order) and the
[licensed evaluation candidate set](docs/evaluation/flask-python-realworld.md).
Its five labels have owner-confirmed human approval; development results are
not independent validation claims.
