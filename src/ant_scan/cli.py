"""CLI entrypoint for ant-scan."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .report import diff_snapshots, format_human_report
from .signals import run_scan


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ant-scan",
        description="Read-only macOS scanner for local Claude Desktop telemetry and fingerprinting artifacts.",
    )
    parser.add_argument("--version", action="version", version=f"ant-scan {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Run a read-only local scan and print redacted results.")
    scan_p.add_argument("--json", action="store_true", help="Emit deterministic JSON output.")
    scan_p.add_argument("--app", type=Path, default=None, help="Override path to Claude.app.")
    scan_p.add_argument("--support-dir", type=Path, default=None, help="Override Claude Application Support dir.")
    scan_p.add_argument("--logs-dir", type=Path, default=None, help="Override Claude Logs dir.")

    diff_p = sub.add_parser("diff", help="Compare two redacted JSON scan snapshots.")
    diff_p.add_argument("old_json", type=Path, help="Older snapshot JSON file.")
    diff_p.add_argument("new_json", type=Path, help="Newer snapshot JSON file.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        result = run_scan(
            app_bundle=args.app,
            app_support=args.support_dir,
            logs_dir=args.logs_dir,
        )
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print(format_human_report(result))
        # Exit 2 only if Claude Desktop environment was completely missing; findings never alter exit code.
        if result["scanner"]["completeness"] == "failed":
            return 2
        return 0

    if args.command == "diff":
        try:
            old_data = json.loads(args.old_json.read_text(encoding="utf-8"))
            new_data = json.loads(args.new_json.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"Error reading snapshot ({type(exc).__name__})", file=sys.stderr)
            return 1
        print(json.dumps(diff_snapshots(old_data, new_data), indent=2, sort_keys=True))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
