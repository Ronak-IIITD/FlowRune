# Flask/Python real-world development evaluation

This is an **exploratory candidate set awaiting human label review**, not a
validated detector benchmark. It contains two security-fix pairs from real
projects and one upstream tutorial control. No detector was changed to fit it.
The [manifest](../../scripts/datasets/flask-python-evaluation.json) records exact
commits, source and historical license hashes, annotated source/sink lines,
label rationales, references and pending review attestations.

## Cohort and provenance

Source and license bytes were checked on 10 December 2026. Each case scans the
**entire, unmodified upstream file**, not an extracted or rewritten snippet.
One source-to-sink issue is annotated per case; other operations in that file
are not implicitly labeled. Line ranges are one-based and inclusive.

| Case ID | Project / revision | Candidate label | Source → sink lines |
| --- | --- | --- | --- |
| `scitokens-sqli-before` | SciTokens `66b075c` | CWE-89 vulnerable | 64 → 83 |
| `scitokens-sqli-fixed` | SciTokens `3dba108` | CWE-89 safe at selected sink | 64 → 83 |
| `opendiamond-traversal-before` | OpenDiamond `d2f20ff` | CWE-22 vulnerable | 130–131 → 137–141 |
| `opendiamond-traversal-fixed` | OpenDiamond `398049c` | CWE-22 safe for specified traversal | 131–132 → 138–142 |
| `flask-tutorial-bound-query` | Flask `2c1b30d` | CWE-89 parameter-binding control | 65–66 → 76–79 |

- **SciTokens:** [CVE-2026-32714 / GHSA-rh5m-2482-966c](https://github.com/advisories/GHSA-rh5m-2482-966c)
  and its [parameter-binding fix](https://github.com/scitokens/scitokens/commit/3dba108853f2f4a6c0f2325c03779bf083c41cf2).
  `KeyCache.addkeyinfo` formats caller-supplied issuer and key ID into a SQLite
  `DELETE`; the fix uses a constant template and binds both arguments. The
  advisory establishes the untrusted-token context. The annotated source is
  a method-argument boundary, **not a visible Flask request**.
- **OpenDiamond:** [CVE-2022-31506 / GHSA-x2pc-fqrw-hc7f](https://github.com/advisories/GHSA-x2pc-fqrw-hc7f)
  and its [safe-join fix](https://github.com/cmusatyalab/opendiamond/commit/398049c187ee644beabab44d6fece82251c1ea56).
  A Flask Blueprint route passes `obj_path` through `_get_obj_absolute_path`
  to `send_file`. The helper changes from `os.path.join` to Werkzeug
  `safe_join`. The negative label concerns that lexical-traversal issue;
  it does not establish symlink safety or whole-application security.
- **Flask tutorial:** [unchanged blog blueprint](https://github.com/pallets/flask/blob/2c1b30d0503cfb064f1cb252e6614a06915a362a/examples/tutorial/flaskr/blog.py).
  The selected `INSERT` binds form values separately. This is a tutorial
  compatibility/hard-negative control, not production prevalence evidence.

The five cases represent **three repository families**, not five independent
projects. Before/fix revisions stay in the same development group. The corpus
has two candidate positives and three candidate negatives; this prevalence is
selected, not representative. The production SQLi pair is non-Flask Python.
Blueprints, route path parameters, form input, class methods, helper calls and
`str.format` preserve realistic unsupported patterns instead of hiding them.

## Exploratory baseline, pending human review

The [recorded report](flask-python-realworld-report.json) was generated against
unchanged detector revision `d5c4b5895a7dd2979a6c2424d8096b8abcfb36f2`,
FlowRune 0.1.0, Python SQL rule 0.3.0, Python path rule 0.1.0,
Tree-sitter 0.25.2 and Python grammar 0.25.0. Manifest SHA-256:
`06ff36abd7f7d6ce6637cddd4a53582310906ec3b1f4d8e840c5e4d09a008550`.

| Slice | Candidate vulnerable / safe | TP / FN / FP / TN | Precision | Recall |
| --- | --- | --- | --- | --- |
| CWE-89 | 1 / 2 | 0 / 1 / 0 / 2 | Undefined (no findings) | 0/1 |
| CWE-22 | 1 / 1 | 0 / 1 / 0 / 1 | Undefined (no findings) | 0/1 |
| Overall | 2 / 3 | 0 / 2 / 0 / 3 | Undefined (no findings) | 0/2 |

**Early stops: 5/5 (100%). Scan failures: 0/5.** Every case emitted
`UNSUPPORTED_FLOW` before its annotated sink: SciTokens at the
`from urllib.error import URLError` on line 11; OpenDiamond at
`from xml.sax.saxutils import quoteattr` on line 15; Flask at the Blueprint
import on line 1. No case produced a finding or unadjudicated result.
The three negative classifications **do not demonstrate that safe operations
were understood**: those paths stopped too.

The first measured blocker is unsupported import handling, not evidence that
`with open(...)` alone would recover these misses. Other known unsupported
features remain beyond those imports. Prioritize only after label review and
expand the cohort before generalizing. A fresh live fetch and an offline run
produced byte-identical reports; the default command refused pending labels
with exit `2`. After committing the harness, reruns identify the new checkout
revision in report metadata; the recorded detector baseline remains above.

## License and distribution boundary

| Project | Historical license | Pinned license |
| --- | --- | --- |
| SciTokens | Apache-2.0 | [`LICENSE`](https://github.com/scitokens/scitokens/blob/66b075c35da18f8364276553513a53c596b4b8e3/LICENSE) |
| OpenDiamond | EPL-1.0; source header credits Carnegie Mellon University | [`LICENSE`](https://github.com/cmusatyalab/opendiamond/blob/d2f20ffff793f88335f2c0244679d7193295abe2/LICENSE) |
| Flask | BSD-3-Clause; copyright Pallets | [`LICENSE.txt`](https://github.com/pallets/flask/blob/2c1b30d0503cfb064f1cb252e6614a06915a362a/LICENSE.txt) |

The loader verifies a historical license file for **each revision**, not just
the current repository metadata. It keeps original source bytes and a matching
license copy in ignored `data/evaluation/flask-python/`. This repository tracks
only acquisition metadata, original label notes, evaluator and aggregate
results; no upstream code, exploit demonstrations or source excerpts are
redistributed. Preserve upstream notices if copying the downloaded corpus.
Redistribution, particularly EPL-covered material or derivatives, requires
separate review. This is provenance evidence, not a legal opinion or a license
choice for FlowRune.

## Reproduce safely

Run from the repository root with the locked Python environment:

```sh
uv sync --locked --extra api
mkdir -p data/evaluation
uv run --no-sync python -m scripts.datasets.flask_python_eval \
  --sources data/evaluation/flask-python --fetch --allow-unreviewed \
  > data/evaluation/flask-python-exploratory.json
```

`--fetch` is explicit opt-in network acquisition of manifest-selected source
and license files, **not a general repository scanner**. No archives, project
dependencies, imports, builds, tests or downloaded programs are executed.
Without `--fetch`, the same command works entirely offline from verified files.
Without `--allow-unreviewed`, pending labels prevent scoring.

Only HTTPS `raw.githubusercontent.com` URLs constructed from validated
repository, commit and path fields are fetched. Redirects and environment
proxies are disabled. Downloads and local reads are bounded; hashes must match
before use. Each source/license file is capped at 64 KiB, with a combined 1 MiB
budget. Fetches share a 120-second budget and socket operations use at most
30-second timeouts. Use a trusted, stable local data directory, not a concurrently
mutating shared filesystem. The exact implemented limits and scoring fields
are in the evaluator and its tests.
Existing mismatched files are not overwritten. After an interrupted acquisition,
inspect the cache and use a fresh `--sources` directory rather than bypassing hashes.

## Scoring contract

- A finding must name the annotated CWE and have its complete sink line range
  inside the labeled sink range. A vulnerable true positive additionally
  requires the source to be inside the annotated source range, with consistent
  trace endpoints and paths. A matching finding before a later stop still counts.
- Duplicate matching findings do not multiply true positives. Wrong source
  evidence at a vulnerable sink is reported as invalid evidence and a false
  positive; without a valid match the issue is also a false negative.
- Findings outside the annotated sink are **unadjudicated**, not invented false
  positives or true positives. Precision concerns annotated issues only; any
  unadjudicated findings require additional review.
- Recall includes **all labeled vulnerable cases**, including unsupported paths
  and scan failures. Failed safe scans never become true negatives. Failures
  are reported separately and cause exit status `2`; low recall does not.
- Undefined precision/recall is JSON `null`, never a fabricated perfect score.
  Overall, per-CWE and repository-family results retain their denominators.
- Early-stop rate counts cases with explicit `UNSUPPORTED_FLOW`,
  `UNRESOLVED_BINDING`, `ANALYSIS_LIMIT`, `AST_LIMIT` or `PARSE_TIMEOUT`
  diagnostics divided by all cases. It does not use
  the always-partial coverage flag. This measures **cases with a stopped modeled
  path**, not the percentage of all application paths explored. Parse/scan
  failures have a separate rate.

Reports omit source text, absolute local paths, scan IDs and timings. Manifest
hash, scanner Git revision, package/rule and grammar versions identify the run.
The cohort is always development-only and never promotion-eligible, even after
its labels are approved.

## Human review gate

All five labels start as `pending`. Agent inspection and an upstream reviewed
advisory **do not constitute independent human approval**.

For each case, a human reviewer should:

1. Verify the source and license hashes, exact revision and upstream fix/advisory.
2. Read the full downloaded file and relevant upstream caller/router context.
   Confirm attacker control, transformations, sink and the precise issue scope.
3. Confirm the inclusive source/sink ranges and the fixed-code hard-negative
   rationale. Correct or reject the candidate rather than treating a CVE-linked
   change as proof every changed line is vulnerable or safe.
4. Record `review.status: "approved"`, their reviewer identity and ISO
   `reviewed_on` date in the manifest only when satisfied. Leave unresolved cases
   pending. Commit label corrections and regenerate the report with its new hash.
5. Run without `--allow-unreviewed` after every case is approved.

An untouched, repository-disjoint corpus, broader safe code and framework
coverage, additional human review, and a predeclared promotion threshold are
still needed before any detector promotion. Observing this cohort's results
makes it unsuitable as that independent final holdout.
