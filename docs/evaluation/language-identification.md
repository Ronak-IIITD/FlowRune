# Browser language identification

**Identify language** is an experimental workspace aid. It reads the current
draft only on request. It runs in the browser, changes no editor settings,
and neither sends code nor initiates a scan. Changing the draft or selected
language clears the result. The 64 KiB editor limit applies. Only the first
8,192 UTF-16 code units are used.

The ten labels are Java, Python, JavaScript, TypeScript, Go, C, C++, Rust, C#
and PHP. The first four have experimental scanner rules. Recognition of the
others grants no parser or scanner support. A snippet can also be outside
the label set. Never use this hint to route code automatically.

## Method

The offline trainer fits one binary term profile per language on original
MIT-licensed teaching examples. Terms include words, adjacent pairs and
selected declaration shapes. Common comments and literals are stripped
heuristically. IDF is computed across training profiles only. The classifier
ranks profiles by the weighted dot product divided by profile length in
vector space. The input normalization factor is common to all candidates.
Distinctive syntax terms get six times the query weight. Scores are
uncalibrated. The classifier abstains on fewer than five input features,
fewer than three matches, insufficient distinctive terms or a lead below
35% over the runner-up. Training is deterministic and uses no user code.

## Evaluation

The two development groups (30 and 20 examples) influenced tuning. Together
they produced 46 correct hints, four abstentions and no wrong hints. A third
group written after freezing the model contains three examples per language.
All groups are hand-authored by the same author and share syntax conventions.
They offer no independent project-level validation.

| Third group | Correct | Abstained | Incorrect |
|---|---:|---:|---:|
| Java | 2 | 0 | 1 |
| Python | 1 | 2 | 0 |
| JavaScript | 1 | 2 | 0 |
| TypeScript | 3 | 0 | 0 |
| Go | 3 | 0 | 0 |
| C | 3 | 0 | 0 |
| C++ | 2 | 1 | 0 |
| Rust | 2 | 1 | 0 |
| C# | 2 | 1 | 0 |
| PHP | 2 | 1 | 0 |

The incorrect prediction was a Java record classified as C#. Macro F1 was
0.787 with abstentions counted as misses. The evaluation prints predictions
by true label and per-language precision, recall, false positive rate and F1.
Precision is undefined without predictions. These measures concern language
labels only. No vulnerability labels or CWE predictions are involved.

On Linux x86-64 with Bun 1.4.4 the model file occupied 31,496 bytes.
For 49 timed repeats after one warmup on the third group, median latency was
0.016 ms and p95 was 0.066 ms. Process RSS was 38,416,384 bytes including
the runtime and evaluation harness. Browser performance may differ.

## Reproduce from apps/web

```sh
bun research/train.ts
bun research/evaluate.ts
sha256sum research/train.ts research/evaluate.ts lib/language-model.json
```

The first command checks exact reproduction. Use `--write` only for an
intentional rebuild. Record new measurements and review changed predictions
before replacing the model. The examples are embedded in the scripts.

| File | SHA-256 |
|---|---|
| Training | `654f8d8b815a757692e679d7bdcba9351d98121a2d1639921dd1a50f834c2e74` |
| Evaluation | `4e0f05b0aab0ef25aee02ad57b2508da0914f77988156bba02912d706aeb2a6e` |
| Model | `35d260906e2f6cd970ed9524cdb967d387b34b866abe2a2363477df68511c113` |
