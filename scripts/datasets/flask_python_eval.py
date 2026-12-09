"""Evaluate reviewed Flask candidates; fetch pinned source only with explicit --fetch."""

import argparse
import hashlib
import http.client
import json
import os
import re
import stat
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Mapping
from datetime import date
from importlib.metadata import version
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from flowrune import __version__
from flowrune.models import Finding, Location
from flowrune.registry import PYTHON_PATH, PYTHON_SQL
from flowrune.scanner import scan_snippet
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

MANIFEST_PATH = Path(__file__).with_name("flask-python-evaluation.json")
MAX_FILE_BYTES = 64 * 1024
MAX_TOTAL_BYTES = 1024 * 1024
FETCH_SECONDS = 120
STOP_CODES = {
    "UNSUPPORTED_FLOW",
    "UNRESOLVED_BINDING",
    "ANALYSIS_LIMIT",
    "AST_LIMIT",
    "PARSE_TIMEOUT",
}
Hash = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Text = Annotated[str, StringConstraints(min_length=1, pattern=r"\S")]
Lines = Annotated[list[Annotated[int, Field(ge=1)]], Field(min_length=2, max_length=2)]


def safe_path(value: str) -> str:
    if any(
        part in {"", ".", ".."} or not re.fullmatch(r"[A-Za-z0-9_.-]+", part)
        for part in value.split("/")
    ):
        raise ValueError("Expected a safe relative POSIX path")
    return value


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class License(Contract):
    spdx: Text
    path: str
    sha256: Hash

    _path = field_validator("path")(safe_path)


class Review(Contract):
    status: Literal["pending", "approved"]
    reviewer: Text | None
    reviewed_on: str | None

    @field_validator("reviewed_on")
    @classmethod
    def valid_date(cls, value: str | None) -> str | None:
        if value is not None:
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                raise ValueError("Expected an ISO date")
            date.fromisoformat(value)
        return value

    @model_validator(mode="after")
    def approved_has_identity(self) -> Self:
        if self.status == "approved" and (not self.reviewer or not self.reviewed_on):
            raise ValueError("Approved labels require a reviewer and review date")
        return self


class EvaluationCase(Contract):
    id: Annotated[str, StringConstraints(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")]
    repository: Annotated[
        str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$")
    ]
    revision: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
    path: str
    sha256: Hash
    license: License
    cwe: Literal["CWE-89", "CWE-22"]
    label: Literal["vulnerable", "safe"]
    source_lines: Lines | None
    sink_lines: Lines
    rationale: Text
    references: list[Text]
    tags: list[Text]
    review: Review

    @field_validator("path")
    @classmethod
    def python_path(cls, value: str) -> str:
        safe_path(value)
        if not value.endswith(".py"):
            raise ValueError("Expected a Python source path")
        return value

    @field_validator("source_lines", "sink_lines")
    @classmethod
    def ordered_lines(cls, value: list[int] | None) -> list[int] | None:
        if value is not None and value[0] > value[1]:
            raise ValueError("Line ranges must be ordered and inclusive")
        return value

    @model_validator(mode="after")
    def vulnerable_has_source(self) -> Self:
        if self.label == "vulnerable" and self.source_lines is None:
            raise ValueError("Vulnerable cases require source lines")
        return self


class Manifest(Contract):
    schema_version: Literal[1]
    dataset_id: Text
    cohort: Literal["development"]
    cases: Annotated[list[EvaluationCase], Field(min_length=1)]

    @model_validator(mode="after")
    def unique_ids(self) -> Self:
        if len({case.id for case in self.cases}) != len(self.cases):
            raise ValueError("Duplicate case IDs")
        return self


def load_manifest(path: Path = MANIFEST_PATH) -> Manifest:
    raw = path.read_bytes()
    if len(raw) > MAX_TOTAL_BYTES:
        raise ValueError("Manifest exceeds byte budget")
    return Manifest.model_validate_json(raw)


def _read_file(path: Path, expected_hash: str) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Expected regular source and license files")
        data = stream.read(MAX_FILE_BYTES + 1)
    _verify(data, expected_hash)
    return data


def _verify(data: bytes, expected_hash: str) -> None:
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("File exceeds 64 KiB limit")
    if hashlib.sha256(data).hexdigest() != expected_hash:
        raise ValueError("File checksum mismatch")


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ValueError("Fetch time budget exhausted")
    return min(30.0, remaining)


def _download(path: str, limit: int, deadline: float) -> bytes:
    # Direct HTTPSConnection uses neither environment proxies nor redirect handling.
    connection = http.client.HTTPSConnection(
        "raw.githubusercontent.com", timeout=_remaining(deadline)
    )
    try:
        connection.connect()
        socket = connection.sock
        if socket is None:
            raise ValueError("HTTPS connection unavailable")
        socket.settimeout(_remaining(deadline))
        connection.request("GET", path)
        socket.settimeout(_remaining(deadline))
        response = connection.getresponse()
        try:
            if response.status != 200:
                raise ValueError("Pinned download rejected (HTTP status is not 200)")
            data = bytearray()
            while True:
                socket.settimeout(_remaining(deadline))
                chunk = response.read1(min(8192, limit + 1 - len(data)))
                _remaining(deadline)
                if not chunk:
                    return bytes(data)
                data.extend(chunk)
                if len(data) > limit:
                    raise ValueError("Download byte budget exceeded")
        finally:
            response.close()
    finally:
        connection.close()


def load_sources(manifest: Manifest, sources: Path, *, fetch: bool = False) -> dict[str, str]:
    """Verify source AND license; the caller-selected parent directory must be trusted/stable."""
    if sources.is_symlink():
        raise ValueError("Sources directory must not be a symlink")
    if fetch:
        sources.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + FETCH_SECONDS
    total = 0
    loaded: dict[str, str] = {}
    for case in manifest.cases:
        for suffix, remote_path, checksum in (
            (".py", case.path, case.sha256),
            (".LICENSE", case.license.path, case.license.sha256),
        ):
            target = sources / f"{case.id}{suffix}"
            try:
                data = _read_file(target, checksum)
            except FileNotFoundError:
                # A dangling symlink must not turn into a permitted download.
                if not fetch or target.is_symlink():
                    raise
                data = _download(
                    f"/{case.repository}/{case.revision}/{remote_path}",
                    min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - total),
                    deadline,
                )
                _verify(data, checksum)
                descriptor = os.open(
                    target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
                )
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(data)
            total += len(data)
            if total > MAX_TOTAL_BYTES:
                raise ValueError("Total source and license byte budget exhausted")
            if suffix == ".py":
                loaded[case.id] = data.decode("utf-8")
    return loaded


def _within(location: Location, lines: list[int]) -> bool:
    return lines[0] <= location.start_line <= location.end_line <= lines[1]


def _valid_evidence(finding: Finding, case: EvaluationCase) -> bool:
    evidence = finding.evidence
    nodes = evidence.flow
    locations = [finding.location, evidence.source, evidence.sink, *(n.location for n in nodes)]
    return (
        all(
            location.path == "snippet.py"
            and (location.start_line, location.start_column)
            < (location.end_line, location.end_column)
            for location in locations
        )
        and finding.location == evidence.sink
        and len(nodes) >= 2
        and nodes[0].kind == "source"
        and nodes[-1].kind == "sink"
        and nodes[0].location == evidence.source
        and nodes[-1].location == evidence.sink
        and (
            case.label == "safe"
            or (case.source_lines is not None and _within(evidence.source, case.source_lines))
        )
    )


def _metrics(cases: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(case["label"] == "vulnerable" and case["matched_findings"] > 0 for case in cases)
    positives = sum(case["label"] == "vulnerable" for case in cases)
    fp = sum(
        (case["label"] == "safe" and case["sink_hits"] > 0)
        or (case["label"] == "vulnerable" and case["invalid_evidence"] > 0)
        for case in cases
    )
    tn = sum(
        case["label"] == "safe" and not case["failed"] and case["sink_hits"] == 0 for case in cases
    )
    return {
        "total": len(cases),
        "labeled_vulnerable": positives,
        "labeled_safe": len(cases) - positives,
        "confusion_matrix": {
            "true_positive": tp,
            "false_positive": fp,
            "false_negative": positives - tp,
            "true_negative": tn,
        },
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / positives if positives else None,
    }


def evaluate(
    manifest: Manifest,
    sources: Mapping[str, str],
    *,
    allow_unreviewed: bool = False,
    scanner_revision: str | None = None,
    manifest_sha256: str | None = None,
) -> tuple[dict[str, Any], int]:
    """Score one annotated issue per case, retaining failed positives in recall."""
    pending = [case.id for case in manifest.cases if case.review.status != "approved"]
    if pending and not allow_unreviewed:
        raise ValueError("Manifest has pending human label reviews; use --allow-unreviewed")
    records: list[dict[str, Any]] = []
    diagnostic_counts: Counter[str] = Counter()
    for case in manifest.cases:
        record: dict[str, Any] = {
            "id": case.id,
            "repository": case.repository,
            "cwe": case.cwe,
            "label": case.label,
            "tags": case.tags,
            "raw_finding_count": 0,
            "target_cwe_finding_count": 0,
            "sink_hits": 0,
            "matched_findings": 0,
            "duplicate_matches": 0,
            "invalid_evidence": 0,
            "unadjudicated_findings": 0,
            "findings": [],
            "diagnostics": [],
            "stopped_early": False,
            "failed": False,
        }
        try:
            code = sources[case.id]
            line_count = len(code.splitlines())
            if case.sink_lines[1] > line_count or (
                case.source_lines is not None and case.source_lines[1] > line_count
            ):
                raise ValueError("Annotation outside source")
            result = scan_snippet(code, language="python")
        except Exception:
            # Preserve an explicit failure, never a fabricated clean scan or exception text.
            record["failed"] = True
            record["diagnostics"] = [{"code": "EVALUATION_SCAN_ERROR", "line": None}]
            diagnostic_counts.update(["EVALUATION_SCAN_ERROR"])
            records.append(record)
            continue
        record["failed"] = (
            result.summary.errors > 0
            or result.summary.files_analyzed != 1
            or any(d.level == "error" for d in result.diagnostics)
        )
        record["raw_finding_count"] = len(result.findings)
        record["diagnostics"] = [
            {"code": d.code, "line": d.location.start_line if d.location else None}
            for d in result.diagnostics
        ]
        codes = {d.code for d in result.diagnostics}
        diagnostic_counts.update(codes)
        record["stopped_early"] = bool(codes & STOP_CODES)
        for finding in result.findings:
            if case.cwe not in finding.cwe:
                continue
            record["target_cwe_finding_count"] += 1
            at_sink = finding.location.path == "snippet.py" and _within(
                finding.location, case.sink_lines
            )
            valid = at_sink and _valid_evidence(finding, case)
            record["findings"].append(
                {
                    "source": finding.evidence.source.model_dump(),
                    "sink": finding.evidence.sink.model_dump(),
                    "location": finding.location.model_dump(),
                    "matched": valid,
                }
            )
            if not at_sink:
                record["unadjudicated_findings"] += 1
            else:
                record["sink_hits"] += 1
                if valid:
                    record["matched_findings"] += 1
                else:
                    record["invalid_evidence"] += 1
        record["duplicate_matches"] = max(0, record["matched_findings"] - 1)
        records.append(record)
    failed = sum(record["failed"] for record in records)
    stopped = sum(record["stopped_early"] for record in records)
    report = {
        "schema_version": 1,
        "dataset_id": manifest.dataset_id,
        "cohort": manifest.cohort,
        "evaluation_mode": "exploratory_unreviewed" if pending else "reviewed_development",
        "promotion_eligible": False,
        "pending_review_ids": pending,
        "manifest_sha256": manifest_sha256,
        "scanner": {
            "revision": scanner_revision,
            "version": __version__,
            "rules": [
                {"id": rule.id, "version": rule.version} for rule in (PYTHON_SQL, PYTHON_PATH)
            ],
            "tree_sitter": version("tree-sitter"),
            "tree_sitter_python": version("tree-sitter-python"),
        },
        "overall": _metrics(records),
        "by_cwe": {
            cwe: _metrics([record for record in records if record["cwe"] == cwe])
            for cwe in sorted({case.cwe for case in manifest.cases})
        },
        "by_repository": {
            repository: _metrics(
                [record for record in records if record["repository"] == repository]
            )
            for repository in sorted({case.repository for case in manifest.cases})
        },
        "analysis": {
            "stopped_early": stopped,
            "stop_rate": stopped / len(records),
            "failed_scans": failed,
            "failed_scan_rate": failed / len(records),
            "cases_by_diagnostic_code": dict(sorted(diagnostic_counts.items())),
        },
        "notes": [
            "Development candidates are not an independent holdout, even after label approval.",
            "Stop diagnostics describe stopped paths, not global analysis completeness.",
            "Coverage.partial is not an early-stop diagnostic.",
            "Target-CWE findings outside annotated sinks are unadjudicated, not false positives.",
            "Invalid evidence at vulnerable sinks contributes an issue-level FP and, without "
            "a valid match, an FN. Matching duplicates do not multiply TP.",
        ],
        "cases": records,
    }
    return report, 2 if failed else 0


def scanner_revision() -> str | None:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=Path(__file__).resolve().parents[2],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    revision = result.stdout.strip()
    return revision if re.fullmatch(r"[0-9a-f]{40}", revision) else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, default=Path("data/evaluation/flask-python"))
    parser.add_argument("--fetch", action="store_true", help="Fetch only checksum-pinned files")
    parser.add_argument("--allow-unreviewed", action="store_true", help="Exploratory scores only")
    args = parser.parse_args()
    try:
        manifest = load_manifest(MANIFEST_PATH)
        if not args.allow_unreviewed and any(
            case.review.status != "approved" for case in manifest.cases
        ):
            raise ValueError("Pending reviews")
        sources = load_sources(manifest, args.sources, fetch=args.fetch)
        report, status = evaluate(
            manifest,
            sources,
            allow_unreviewed=args.allow_unreviewed,
            scanner_revision=scanner_revision(),
            manifest_sha256=hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest(),
        )
    except (OSError, ValueError, http.client.HTTPException):
        parser.exit(
            2,
            "Cannot evaluate Flask corpus: invalid manifest, pending reviews, "
            "or unavailable/unverified source or license; "
            "review inputs (use --allow-unreviewed only for exploratory scoring).\n",
        )
    print(json.dumps(report, indent=2, sort_keys=True))
    return status


if __name__ == "__main__":
    sys.exit(main())
