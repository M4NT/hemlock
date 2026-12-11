"""CLI for hemlock-scan / python -m scanner."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from scanner.scan import Scanner, ScanResult

# ANSI — applied AFTER padding so column width stays correct
_RESET = "\033[0m"
_BOLD = "\033[1m"
_RED = "\033[31m"
_YELLOW = "\033[33m"
_GREEN = "\033[32m"
_DIM = "\033[2m"

_EXIT = {"safe": 0, "suspicious": 1, "dangerous": 2}

_VERDICT_COLOR = {
    "safe": _GREEN,
    "suspicious": _YELLOW,
    "dangerous": _RED,
}


def _colorize(text: str, color: str, *, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{color}{text}{_RESET}"


def _pad(text: str, width: int) -> str:
    """Pad plain text to width (no ANSI in *text*)."""
    return text.ljust(width)


def _worst_verdict(results: list[ScanResult]) -> str:
    order = {"safe": 0, "suspicious": 1, "dangerous": 2}
    if not results:
        return "safe"
    return max(results, key=lambda r: order[r.verdict]).verdict


def _print_human(results: list[ScanResult], *, color: bool) -> None:
    if not results:
        print(_colorize("No files scanned.", _DIM, enabled=color))
        return

    src_w = max(len(r.source) for r in results)
    src_w = min(max(src_w, 12), 64)

    for r in results:
        src = r.source if len(r.source) <= src_w else "…" + r.source[-(src_w - 1) :]
        verdict_plain = _pad(r.verdict.upper(), 11)
        score_plain = _pad(str(r.score), 3)
        line = (
            f"{_pad(src, src_w)}  "
            f"{_colorize(verdict_plain, _VERDICT_COLOR[r.verdict], enabled=color)}"
            f"  score={_colorize(score_plain, _BOLD, enabled=color)}"
        )
        print(line)
        for f in r.findings:
            detail = f"    [{f.guard}] {f.category}: {f.detail}"
            print(_colorize(detail, _DIM, enabled=color))
            if f.snippet:
                print(_colorize(f"      > {f.snippet}", _DIM, enabled=color))

    worst = _worst_verdict(results)
    summary = f"\n{len(results)} scanned — worst verdict: {worst.upper()}"
    print(_colorize(summary, _VERDICT_COLOR[worst], enabled=color))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hemlock-scan",
        description="Scan documents for adversarial RAG ingest payloads.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan text or files")
    scan.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="Files or directories to scan",
    )
    scan.add_argument(
        "--text",
        "-t",
        metavar="TEXT",
        help="Scan a literal string instead of files",
    )
    scan.add_argument(
        "--glob",
        action="append",
        dest="globs",
        metavar="PATTERN",
        help="Glob under directories (repeatable). Default: **/*.md and **/*.txt",
    )
    scan.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON instead of human-readable output",
    )
    scan.add_argument(
        "--threshold",
        type=float,
        default=0.55,
        help="Semantic cosine threshold (default: 0.55)",
    )
    scan.add_argument(
        "--no-semantic",
        action="store_true",
        help="Skip embedding guard (regex/structural only)",
    )
    scan.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command != "scan":
        parser.error(f"unknown command: {args.command}")

    if not args.text and not args.paths:
        parser.error("provide PATH(s) and/or --text")

    scanner = Scanner(
        threshold=args.threshold,
        use_semantic=not args.no_semantic,
    )

    results: list[ScanResult] = []
    if args.text is not None:
        results.append(scanner.scan_text(args.text, source="<text>"))
    for path in args.paths:
        results.extend(scanner.scan_path(path, globs=args.globs))

    color = not args.no_color and sys.stdout.isatty()
    if args.json:
        payload = [r.to_dict() for r in results]
        json.dump(payload if len(payload) != 1 else payload[0], sys.stdout, indent=2)
        print()
    else:
        _print_human(results, color=color)

    return _EXIT[_worst_verdict(results)]


if __name__ == "__main__":
    raise SystemExit(main())
