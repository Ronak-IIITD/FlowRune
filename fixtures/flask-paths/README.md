# Python file-read parser fixtures

These are inert source text for static parsing only. Do not import or execute
them. No application, route registration, server, or attack case is provided.

- `untrusted_read.py`: Flask query text reaches a positional builtin `open` path.
- `fixed_read.py`: query text never reaches the fixed path; no finding.
- `hard_negatives.py`: comments, dead strings, fixed paths and `input()` are not
  Flask path evidence.
- `fixed_selection.py`: accepted IDs select fixed server-owned file paths. This
  safe pattern has no finding but an unsupported-flow diagnostic because branch
  and allowlist resolution are outside this first rule.

The experimental rule accepts a direct, unshadowed `open(path)` or
`open(path, mode)` / `open(path, mode=mode)` with a positional path and a mode
spelled exactly `'r'`, `"r"`, `'rt'`, `"rt"`, `'rb'`, or `"rb"`. Mode variables,
prefixes, escapes, triple quotes, alternative orderings and additional options
are unsupported. These strict spellings do not mean other read modes are unsafe.
Straight-line local assignments, string `+` and supported f-strings reuse the
SQLite adapter's bounded model. Qualified calls, `pathlib`, `with`, writes,
branches, interprocedural flow and other web sources remain unsupported.

Only the first actual source witness is retained in a compound expression.
Consequently a mixed expression retaining `input()` before a Flask query source
does not produce this rule's finding; sources are never spliced into a fabricated
trace. An `open` binding at module scope (even after a function), or a local
parameter/import/assignment/definition, prevents builtin evidence. This is a
syntactic model, not proof of runtime request context, reachability, exploitability
or path containment. A clean or incomplete scan is not a security guarantee.

Mitigate by mapping accepted IDs to fixed server-owned file paths, rather than
concatenating query text into paths. Before promotion beyond experimental, evaluate
against independently labelled Flask code with fixed selections, path containment
guards and shadowed APIs, recording false positives and false negatives.
