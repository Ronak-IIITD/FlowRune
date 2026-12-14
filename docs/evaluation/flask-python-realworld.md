# Flask/Python real-world development evaluation

This is a **human-reviewed development set**, not a
validated detector benchmark. It contains two security-fix pairs from real
projects and one upstream tutorial control. The baseline measurements preceded
detector changes; subsequent import handling was informed by this development set.
The [manifest](../../scripts/datasets/flask-python-evaluation.json) records exact
commits, source and historical license hashes, annotated source/sink lines,
label rationales, references and review attestations.

## Cohort and provenance

Source and license bytes were checked on 10 December 2026. Each case scans the
**entire, unmodified upstream file**, not an extracted or rewritten snippet.
One source-to-sink issue is annotated per case; other operations in that file
are not implicitly labeled. Line ranges are one-based and inclusive.

| Case ID | Project / revision | Reviewed label | Source → sink lines |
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
has two positives and three negatives; this prevalence is
selected, not representative. The production SQLi pair is non-Flask Python.
Blueprints, route path parameters, form input, class methods, helper calls and
`str.format` preserve realistic unsupported patterns instead of hiding them.

## Original exploratory baseline (historical)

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

## Reviewed baseline before import handling

The owner confirmed that all five source/fix contexts and annotated spans were
reviewed and approved **unchanged**, reviewer **Ronak-IIITD**, date
**2026-12-10**. This records the owner's attestation; it is not an independent
external review or detector promotion.

The [reviewed baseline](flask-python-reviewed-baseline.json) uses the unchanged
core at `5cf8369820d50a712c6e534c6889d4dfb599416b`, SQL rule 0.3.0 and path
rule 0.2.0. The path rule includes the separately delivered keyword-path and
encoding support. Before measuring, the working core was verified identical to
that revision. No unreviewed override was used. The approved manifest SHA-256 is
`34093f31470ec439b5ab20d1d31154e9172f3dcfc15af37e24cac405092292d4`.

Results remained **0/2 recall, undefined precision, 5/5 early stops and 0/5
failures**, with the same import diagnostics as the original baseline.
The original exploratory report above is preserved as historical evidence;
approval does not rewrite its manifest hash, versions or pending-review status.

## Named-import extension

The [post-extension report](flask-python-named-imports-report.json) was generated
without `--allow-unreviewed` at implementation commit
`1b4139a88df71cc3c6d6e7af27359f5eeb97f30b`, before the report-only commit.
Its approved manifest is identical to the reviewed baseline's.

Python SQL rule 0.4.0 and path rule 0.3.0 continue past module-level named,
unaliased `from` imports as opaque bindings. They invalidate matching tracked
values without granting Flask/SQLite provenance. Exact framework import rules,
lexical shadowing guards and the separate built-in `open` guard remain intact.
Aliases, wildcards and function-local imports remain unsupported. No imported
code runs.

The extension removes the first import barrier but **does not improve recall
on this cohort**: recall remains 0/2, precision undefined, early stops 5/5 and
failures 0/5. All results remain development-only and partial.

| Cases | Reviewed baseline stop | After named imports |
| --- | --- | --- |
| SciTokens before/fix | Import, line 11 | `try` import fallback, line 13 |
| OpenDiamond before | Import, line 15 | Chained module assignment, line 26 |
| OpenDiamond fixed | Import, line 15 | Chained module assignment, line 27 |
| Flask tutorial | Import, line 1 | Unmodeled `Blueprint` initialization, line 13 |

The regression suite proves supported flows can now cross these import shapes
with precise UTF-8 source/transform/sink spans. Parameter binding, fixed paths,
shadowing and receiver/value rebinding remain hard negatives. The measured
shift in stop locations is not evidence that the real vulnerable sinks were
reached; subsequent unsupported setup and flow need separate extensions.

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
  --sources data/evaluation/flask-python --fetch \
  > data/evaluation/flask-python-reviewed.json
```

`--fetch` is explicit opt-in network acquisition of manifest-selected source
and license files, **not a general repository scanner**. No archives, project
dependencies, imports, builds, tests or downloaded programs are executed.
Without `--fetch`, the same command works entirely offline from verified files.
The current five labels are approved. Pending labels in future revisions still
prevent scoring unless explicitly opted into with `--allow-unreviewed`.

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

All five labels were initially `pending`; the owner's explicit confirmation is
now recorded as approval by Ronak-IIITD on 2026-12-10. Agent inspection and an
upstream reviewed advisory **do not constitute independent human approval**.

For new or revised cases, a human reviewer should:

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

## Compare reviewed snapshots offline

From the repository root, run the following with the locked environment.

```sh
uv run --locked python -m scripts.datasets.compare_flask_reports \
  docs/evaluation/flask-python-reviewed-baseline.json \
  docs/evaluation/flask-python-named-imports-report.json
```

Both inputs must match the checked-in approved manifest. The historical exploratory
report has a different review state and hash and is rejected. The comparison
uses case IDs regardless of order. Only changed rows appear in each difference
section. Expect five diagnostic changes and zero outcome changes. Both snapshots
have five early stops, zero scan failures, recall 0/2 and undefined precision.
A failed case has a null match count in the differences and still contributes
to the original end-to-end recall denominator. The tool compares recorded
results offline without rechecking upstream source bytes or rerunning scans.
