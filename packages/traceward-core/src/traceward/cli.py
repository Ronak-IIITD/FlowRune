"""CLI shares the exact result contract with the Python library."""

import argparse
import json
import sys
from importlib.metadata import version
from pathlib import Path

from traceward import __version__
from traceward.models import ScanResult
from traceward.registry import RULES, SUPPORTED_LANGUAGES
from traceward.sarif import sarif_log
from traceward.scanner import LANGUAGES, scan_path


def exit_code(result: ScanResult, fail_on: str, confidence: str, strict: bool) -> int:
    if result.summary.errors:
        return 2
    if strict and result.coverage.partial:
        return 3
    # Current registry only emits high severity / medium confidence candidates.
    if result.findings and fail_on not in {"none", "critical"} and confidence != "high":
        return 1
    return 0


def render_text(result: ScanResult) -> str:
    lines = [
        f"TraceWard {__version__} · experimental static vulnerability scanner",
        "PARTIAL COVERAGE — no supported findings does not certify security.",
    ]
    for finding in result.findings:
        loc = finding.location
        lines.extend(
            [
                f"{loc.path}:{loc.start_line}:{loc.start_column}: "
                f"{finding.severity.upper()} {', '.join(finding.cwe)} {finding.title}",
                f"  {finding.rule_id} · {finding.confidence} confidence · {finding.evidence_level}",
            ]
        )
        for step in finding.evidence.flow:
            lines.append(f"  {step.kind}: line {step.location.start_line} ({step.symbol})")
        lines.append(f"  {finding.guidance}")
    for diagnostic in result.diagnostics:
        lines.append(f"{diagnostic.level.upper()} {diagnostic.code}: {diagnostic.message}")
    lines.append(
        f"{result.summary.files_analyzed}/{result.summary.files_discovered} files analyzed; "
        f"{len(result.findings)} findings; {result.summary.errors} errors. ML disabled."
    )
    lines.extend(result.coverage.limitations)
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="TraceWard experimental static vulnerability scanner"
    )
    parser.add_argument("--version", action="version", version=f"TraceWard {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan")
    scan.add_argument("path", type=Path)
    scan.add_argument(
        "--language",
        choices=sorted(SUPPORTED_LANGUAGES),
        help="Scan only this language (default: detect by file extension)",
    )
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan.add_argument("--output", type=Path)
    scan.add_argument("--exclude", action="append", default=[])
    scan.add_argument(
        "--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high"
    )
    scan.add_argument("--min-confidence", choices=["high", "medium", "low"], default="medium")
    scan.add_argument("--fail-on-partial", action="store_true")
    rules = commands.add_parser("rules")
    rules.add_argument("action", nargs="?", choices=["list"], default="list")
    rules.add_argument(
        "--language",
        choices=sorted(SUPPORTED_LANGUAGES),
        default="java",
        help="Rule language (default: java)",
    )
    commands.add_parser("doctor")
    args = parser.parse_args()
    if args.command == "doctor":
        print(f"TraceWard {__version__}; Python {sys.version.split()[0]}")
        for package in [
            "tree-sitter",
            *(f"tree-sitter-{lang}" for lang in sorted(SUPPORTED_LANGUAGES)),
            "pydantic",
        ]:
            print(f"{package}: {version(package)}")
        print("Parser bindings installed. ML disabled: no validated model artifact installed.")
        return 0
    if args.command == "rules":
        selected = [rule.model_dump() for rule in RULES.values() if rule.language == args.language]
        print(json.dumps(selected[0] if len(selected) == 1 else selected, indent=2))
        return 0
    if args.output:
        try:
            source = args.path.resolve()
            destination = args.output.resolve()
            existing_file = args.output.is_file()
            # Reject linked reports without walking excluded sources for inode aliases.
            if (
                destination == source
                or args.output.is_symlink()
                or (
                    source.is_dir()
                    and destination.is_relative_to(source)
                    and destination.suffix.lower() in LANGUAGES
                )
                or (existing_file and source.is_file() and args.output.samefile(source))
                or (existing_file and args.output.stat().st_nlink > 1)
            ):
                print(
                    "Unsafe report output: source paths and linked destinations are not allowed.",
                    file=sys.stderr,
                )
                return 2
        except (OSError, RuntimeError):
            print("Cannot validate report output.", file=sys.stderr)
            return 2
    result = scan_path(args.path, tuple(args.exclude), language_filter=args.language)
    status = exit_code(result, args.fail_on, args.min_confidence, args.fail_on_partial)
    if args.format == "json":
        output = result.model_dump_json(indent=2) + "\n"
    elif args.format == "sarif":
        output = json.dumps(sarif_log(result, status), indent=2) + "\n"
    else:
        output = render_text(result)
    if args.output:
        try:
            args.output.write_text(output, encoding="utf-8")
        except OSError:
            print("Cannot write report output.", file=sys.stderr)
            return 2
    else:
        print(output, end="")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
