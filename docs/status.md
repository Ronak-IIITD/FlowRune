# Implementation status

## Verified capabilities

Progress is tracked through working features and release gates. The previous
60% number counted initial issues equally and did not measure product completion.

- Java, Python, JavaScript and TypeScript CLI scans with JSON and SARIF 2.1.0 reports.
- Experimental Python CWE-22 evidence for selected Flask query parameters that reach built-in file reads.
- File-read paths may be positional or passed as `file=`, with optional literal text encodings.
- Both Python rules can cross module-level named, unaliased `from` imports as
  opaque bindings without manufacturing source/sink provenance.
- Bounded FastAPI snippet endpoint and CLI/API parity. Disconnected clients
  release scan slots after worker cleanup, and scan responses prohibit caching.
- Next.js scan workspace with evidence selection, diagnostics and JSON export.
- Offline SVM, Random Forest and XGBoost research harness, safe JSON SVM inference,
  provenance checks, train-only TF-IDF and repository-family split validation.
- CVE-linked MegaVul acquisition pipeline and exploratory measured baseline.
- Python matrix, audit, package, ML and browser checks in CI.

The web proxy enforces per-session and process-wide scan limits, cancels
disconnected uploads and returns retry guidance. Workers start without server
environment variables. See [security boundaries](../SECURITY.md) for the
remaining deployment requirements.

## Remaining release gates

- Independent manual review of corpus labels, hard negatives and an untouched
  holdout for detector/model promotion. Current ML recall is insufficient.
- Production model inference and hybrid prioritization.
- Local beta release review and verification of third-party obligations.
- Additional isolation and abuse controls before public hosting.
- Roadmap work includes additional languages, expanded CWE coverage,
  bounded repository fetching and interprocedural analysis.

## Next milestones, in order

1. **Measure real-world Flask/Python detection (M2A evaluation).** Build and
   manually review licensed SQL-injection, path-traversal, safe and unsupported
   cases. Freeze source/detector revisions; report precision, end-to-end recall,
   failures and explicit early stops with denominators. The
   [reviewed development cohort](evaluation/flask-python-realworld.md) preserves
   security-fix pairs; the owner confirmed all five labels/spans unchanged on
   2026-12-10. Its frozen reviewed baseline has 0/2 recall, undefined precision
   and early stops in 5/5 cases. It is not an untouched promotion holdout.
2. **Fix the largest measured gaps (M2A).** Rank misses by observed cause before
   extending rules. `with open(...)` is a candidate, not a predetermined winner.
   Each extension needs precise source/transform/sink evidence, vulnerable and
   hard-negative fixtures, unsupported/error cases and a repeatable comparison
   with the frozen baseline. Keep detector maturity experimental until promotion
   requirements are independently met. The first import barrier is addressed;
   corpus recall remains 0/2 and early stops 5/5 at later unsupported setup.
3. **Bounded GitHub repository scanning (M2B).** Retrieve an exact full commit
   from an approved public GitHub host with strict byte/file/time limits,
   redirect/SSRF defenses and safe handling of paths, symlinks and archives.
   Never execute project code. Reuse the existing scanner and JSON/SARIF reports;
   verify commit identity, cleanup, refusal cases and a reproducible real-repo
   demonstration before enabling the delivery surface.
4. **Prepare a beta.** Target the local CLI and private dashboard. Verify the
   [MIT license](../LICENSE) in both distributions, review third-party
   obligations and document supported behavior and measured limitations.
   Review the release artifacts and verify CI for the exact release revision.
   Public hosting additionally requires filesystem and network isolation,
   shared rate limits across instances and sign-in, cancellation and retention
   checks, private security reporting and abuse tests.

## Delivered scanner

- Installable `flowrune-core`, pinned uv environment, CLI and typed result model.
- Tree-sitter Java, Python, JavaScript and TypeScript parsers with UTF-8 byte spans.
- Experimental CWE-89 rules for Java servlet/JDBC, Python console and Flask/SQLite, and Node.js command-line SQLite flows.
- Python f-strings and JavaScript/TypeScript untagged templates with known string
  fields carry source evidence into SQLite queries. Unsupported conversions and
  substitutions stop the affected path with a diagnostic.
- Bounded file discovery, JSON/text reports, deterministic finding fingerprints.
- Regression suite, lint, strict type check, schema and CI workflow.

## Initial architecture decisions

- Python 3.11–3.14, uv packaging at repository root, incremental package layout.
- Tree-sitter and grammar packages pinned independently in `uv.lock`.
- Pydantic result contract; core imports no web framework.
- Models run through the offline research CLI; production promotion is pending evaluation.
- Always partial; syntactic API matching yields heuristic candidates, not
  validated `static_supported` findings.
- Keep the pinned parser's native timeout despite its deprecated API; a future
  service must additionally use isolated processes and OS resource limits.
- No database, persistence, outbound model requests, build execution or telemetry.
