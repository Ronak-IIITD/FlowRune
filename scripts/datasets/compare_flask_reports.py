"""Compare reviewed development snapshots without downloading or running source."""

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from scripts.datasets.flask_python_eval import MANIFEST_PATH, _metrics, load_manifest

Report = dict[str, Any]


def snapshot(report: Report, manifest_path: Path) -> Report:
    manifest = load_manifest(manifest_path)
    if (
        report["schema_version"] != 1
        or report["dataset_id"] != manifest.dataset_id
        or report["cohort"] != "development"
        or report["evaluation_mode"] != "reviewed_development"
        or report["pending_review_ids"] != []
        or report["manifest_sha256"] != hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    ):
        raise ValueError("Expected a reviewed report for the selected manifest")
    rows = report["cases"]
    if not isinstance(rows, list):
        raise ValueError("Expected a list of cases")
    index = {row["id"]: row for row in rows}
    if len(index) != len(rows) or set(index) != {case.id for case in manifest.cases}:
        raise ValueError("Duplicate, missing or unexpected cases")
    outcomes = {}
    for case in manifest.cases:
        row = index[case.id]
        if case.review.status != "approved" or any(
            row[key] != getattr(case, key) for key in ("repository", "label", "cwe")
        ):
            raise ValueError("Case metadata differs from approved manifest")
        for key in ("matched_findings", "sink_hits", "invalid_evidence", "unadjudicated_findings"):
            if type(row[key]) is not int or row[key] < 0:
                raise ValueError("Invalid case count")
        if any(type(row[key]) is not bool for key in ("failed", "stopped_early")):
            raise ValueError("Invalid analysis status")
        if row["failed"] and row["matched_findings"]:
            raise ValueError("Failed case cannot have a match")
        outcomes[case.id] = {
            "matched": None if row["failed"] else row["matched_findings"],
            "sink_hits": row["sink_hits"],
            "invalid_evidence": row["invalid_evidence"],
            "unadjudicated": row["unadjudicated_findings"],
            "failed": row["failed"],
            "stopped_early": row["stopped_early"],
        }
    metrics = _metrics(rows)
    if metrics != report["overall"]:
        raise ValueError("Reported metrics disagree with case outcomes")
    return {
        "revision": report["scanner"]["revision"],
        "metrics": metrics,
        "failed": sum(row["failed"] for row in rows),
        "stopped_early": sum(row["stopped_early"] for row in rows),
        "outcomes": outcomes,
        "diagnostics": {key: row["diagnostics"] for key, row in index.items()},
    }


def compare(before: Report, after: Report, manifest: Path = MANIFEST_PATH) -> Report:
    old, new = snapshot(before, manifest), snapshot(after, manifest)
    result: Report = {"manifest_sha256": before["manifest_sha256"], "promotion_eligible": False}
    for field in ("outcomes", "diagnostics"):
        left, right = old.pop(field), new.pop(field)
        result[field] = {
            key: {"before": value, "after": right[key]}
            for key, value in left.items()
            if value != right[key]
        }
    result.update(before=old, after=new)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    args = parser.parse_args()
    try:
        print(
            json.dumps(
                compare(*(json.loads(p.read_bytes()) for p in (args.before, args.after))),
                indent=2,
                sort_keys=True,
            )
        )
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
