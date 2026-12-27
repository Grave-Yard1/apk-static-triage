"""Command-line interface for apk-static-triage."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
import zipfile

from apk_static_triage import __version__
from apk_static_triage.analyzer import SEVERITY_ORDER, analyze_apk
from apk_static_triage.reporter import format_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apk-static-triage",
        description="Zero-dependency static security triage for Android APK archives.",
    )
    parser.add_argument("apk", type=Path, help="Path to an APK (or ZIP) file to inspect.")
    parser.add_argument(
        "-f",
        "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="Output report format (default: text).",
    )
    parser.add_argument("-o", "--output", type=Path, help="Write report output to a file.")
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=5 * 1024 * 1024,
        help="Maximum uncompressed entry size to scan for secrets/URLs (default: 5 MiB).",
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit with code 2 if any finding meets or exceeds this severity.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = analyze_apk(args.apk, max_bytes=args.max_bytes)
    except (FileNotFoundError, zipfile.BadZipFile) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    rendered = format_report(report, args.format)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f.severity, 9) <= threshold for f in report.findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
