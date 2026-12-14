# FlowRune v0.1.0

First official release for local use on Linux x64. The CLI and private
dashboard run on your machine. Detection is experimental.

## What's included

- Five static rules across Java, Python, JavaScript and TypeScript. Review
  source locations, evidence paths, warnings and suggested fixes.
- A private workspace with an expiring sign-in session, bounded scan requests
  and cancellation. Export JSON from the workspace or use the CLI for SARIF.
- A model lab on the homepage with seven recorded Java test results across
  MegaVul and Juliet. Switch datasets and classifiers to inspect recall,
  precision, false alarms and missed examples. ML inference stays disabled.

## Install

Download the wheel, source archive and `SHA256SUMS` from this release into
one directory. Verify them with `sha256sum --check --strict SHA256SUMS`.
Stop if verification fails. For the CLI, use Python 3.11–3.14 and install the
wheel in a fresh virtual environment. For the dashboard, install uv, Node.js
22 or newer and Bun 1.4.4 or newer. Extract `flowrune_core-0.1.0.tar.gz`,
enter the extracted directory and run `./start.sh`. Visit
<http://127.0.0.1:3000> and use the key printed in your terminal.

## Limitations

Keep both servers on loopback. The Python API has no sign-in requirement.
The workspace is designed for a single local operator. Review exported reports
for sensitive details before sharing them.

A clean scan cannot establish safety. The reviewed Flask development set
had early stops in all five cases and zero detections among two labeled
positives. Independent accuracy validation remains open. Model lab scores
describe separate offline experiments with different datasets and splits.

FlowRune code is MIT licensed. The source archive includes third-party
notices and the dashboard's redistribution-approved lighthouse artwork.
