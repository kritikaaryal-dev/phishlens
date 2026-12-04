"""Command-line interface.

Examples
--------
    python -m phishlens samples/paypal_phish.eml
    python -m phishlens samples/ --html report.html --iocs iocs.csv
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .analyzer import analyze
from .parser import parse_file
from .report import print_console, write_html, write_iocs, write_json


def collect(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files.extend(sorted(p.glob("*.eml")))
        elif p.is_file():
            files.append(p)
        else:
            raise FileNotFoundError(p)
    return files


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="phishlens",
        description="Analyze .eml files and score how likely each one is to be phishing.")
    p.add_argument("paths", nargs="+", type=Path, help=".eml files or folders of them")
    p.add_argument("--html", type=Path, help="write an HTML report")
    p.add_argument("--json", type=Path, help="write full results as JSON")
    p.add_argument("--iocs", type=Path, help="write indicators (URLs, IPs, hashes) as CSV")
    p.add_argument("--fail-at", type=int, metavar="SCORE",
                   help="exit with code 2 if any email scores at or above SCORE")
    p.add_argument("-q", "--quiet", action="store_true", help="no console output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        files = collect(args.paths)
    except FileNotFoundError as exc:
        print(f"error: not found: {exc}", file=sys.stderr)
        return 1
    if not files:
        print("error: no .eml files found", file=sys.stderr)
        return 1

    reports = []
    for f in files:
        try:
            reports.append(analyze(parse_file(f)))
        except Exception as exc:  # one broken email should not stop a batch
            print(f"warning: could not analyze {f}: {exc}", file=sys.stderr)

    if not args.quiet:
        print_console(reports)
    if args.json:
        write_json(reports, args.json)
    if args.iocs:
        n = write_iocs(reports, args.iocs)
        if not args.quiet:
            print(f"{n} indicator(s) written to {args.iocs}")
    if args.html:
        write_html(reports, args.html)
        if not args.quiet:
            print(f"HTML report written to {args.html}")

    if args.fail_at is not None and any(r.score >= args.fail_at for r in reports):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
