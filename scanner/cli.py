"""CLI interface for Hemlock standalone scanner.

Provides terminal output with proper ANSI colorization, JSON export,
and exit codes matching the ScanRepo / CI convention:
  0 = Safe
  1 = Suspicious
  2 = Dangerous
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from scanner.scan import Scanner, ScanResult

# ── ANSI Color Helpers ───────────────────────────────────────────────────────

_COLOR_RESET = "\033[0m"
_COLOR_RED = "\033[31m"
_COLOR_GREEN = "\033[32m"
_COLOR_YELLOW = "\033[33m"
_COLOR_BOLD = "\033[1m"
_COLOR_GRAY = "\033[90m"


def _colorize(text: str, color: str, use_color: bool = True) -> str:
    if not use_color:
        return text
    return f"{color}{text}{_COLOR_RESET}"


def _format_verdict(verdict: str, use_color: bool = True) -> str:
    verdict_upper = verdict.upper()
    if verdict == "dangerous":
        return _colorize(f"{verdict_upper:<11}", _COLOR_RED + _COLOR_BOLD, use_color)
    elif verdict == "suspicious":
        return _colorize(f"{verdict_upper:<11}", _COLOR_YELLOW + _COLOR_BOLD, use_color)
    else:
        return _colorize(f"{verdict_upper:<11}", _COLOR_GREEN, use_color)


# ── Formatting functions ─────────────────────────────────────────────────────

def _print_table(results: list[ScanResult], use_color: bool = True) -> None:
    # Table header
    header_target = "Target"
    header_verdict = "Verdict"
    header_score = "Score"
    header_findings = "Findings"

    # Pre-calculate widths (strip ANSI for width calculation)
    max_target_len = max(len(r.target) for r in results) if results else 10
    max_target_len = min(max(max_target_len, 20), 60)

    print()
    print(
        f"{header_target:<{max_target_len}}  "
        f"{header_verdict:<11}  "
        f"{header_score:<6}  "
        f"{header_findings}"
    )
    print("-" * (max_target_len + 35))

    for r in results:
        # Display target truncated if too long
        display_target = r.target
        if len(display_target) > max_target_len:
            display_target = "..." + display_target[-(max_target_len - 3):]

        # Pad BEFORE colorizing to avoid ANSI width miscalculation bug
        verdict_str = _format_verdict(r.verdict, use_color=use_color)
        score_str = f"{r.score:>3}/100"
        if r.score >= 80 and use_color:
            score_str = _colorize(score_str, _COLOR_RED)
        elif r.score >= 40 and use_color:
            score_str = _colorize(score_str, _COLOR_YELLOW)

        findings_summary = f"{len(r.findings)} finding(s)"
        if r.findings:
            top_finding = r.findings[0]
            findings_summary += f" ({top_finding.detail[:40]})"

        print(
            f"{display_target:<{max_target_len}}  "
            f"{verdict_str}  "
            f"{score_str:<6}  "
            f"{findings_summary}"
        )

        # Print individual finding details if dangerous or suspicious
        if r.findings and r.verdict in ("dangerous", "suspicious"):
            for f in r.findings:
                sev_color = _COLOR_RED if f.severity == "critical" else (_COLOR_YELLOW if f.severity == "high" else _COLOR_GRAY)
                sev_label = _colorize(f"[{f.severity.upper()}]", sev_color, use_color)
                print(f"    {sev_label} {f.detail}")
                if f.snippet:
                    print(f"      {_colorize(f.snippet[:90], _COLOR_GRAY, use_color)}")

    print("-" * (max_target_len + 35))


def _print_summary(results: list[ScanResult], total_time_ms: float, use_color: bool = True) -> None:
    total = len(results)
    safe = sum(1 for r in results if r.verdict == "safe")
    suspicious = sum(1 for r in results if r.verdict == "suspicious")
    dangerous = sum(1 for r in results if r.verdict == "dangerous")

    safe_str = _colorize(f"{safe} safe", _COLOR_GREEN, use_color)
    susp_str = _colorize(f"{suspicious} suspicious", _COLOR_YELLOW, use_color) if suspicious else f"{suspicious} suspicious"
    dang_str = _colorize(f"{dangerous} dangerous", _COLOR_RED + _COLOR_BOLD, use_color) if dangerous else f"{dangerous} dangerous"

    print(
        f"\nSummary: {total} scanned in {total_time_ms:.1f}ms | "
        f"{safe_str}, {susp_str}, {dang_str}\n"
    )


# ── Main Entry Point ─────────────────────────────────────────────────────────

def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hemlock-scan",
        description="Hemlock Standalone Ingest Security Scanner — Scan documents before RAG ingestion",
    )
    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    scan_parser = subparsers.add_parser("scan", help="Scan documents, directories, or text")
    scan_parser.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Path to file or directory to scan",
    )
    scan_parser.add_argument(
        "--text",
        type=str,
        default=None,
        help="Scan raw text provided as argument",
    )
    scan_parser.add_argument(
        "--glob",
        action="append",
        dest="globs",
        default=None,
        help="File glob patterns to include (can be repeated, e.g. --glob '**/*.md' --glob '**/*.txt')",
    )
    scan_parser.add_argument(
        "--threshold",
        type=float,
        default=0.80,
        help="Cosine similarity threshold for embedding defense (default: 0.80)",
    )
    scan_parser.add_argument(
        "--fast",
        "--no-embeddings",
        action="store_true",
        dest="fast",
        help="Run fast structural heuristic scanning without embedding model",
    )
    scan_parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Output results as JSON",
    )
    scan_parser.add_argument(
        "--no-color",
        action="store_true",
        dest="no_color",
        help="Disable ANSI colors in terminal output",
    )

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = create_parser()

    # If invoked directly with arguments and first arg is not "scan" or "--help", default to "scan"
    args_list = argv if argv is not None else sys.argv[1:]
    if args_list and args_list[0] not in ("scan", "-h", "--help"):
        args_list = ["scan"] + args_list
    elif not args_list:
        args_list = ["scan", "."]

    args = parser.parse_args(args_list)

    if args.command == "scan":
        scanner = Scanner(
            use_embeddings=not args.fast,
            threshold=args.threshold,
        )

        start_time = time.perf_counter()
        results: list[ScanResult] = []

        if args.text is not None:
            results.append(scanner.scan_text(args.text, target="<text>"))
        elif args.path is not None:
            target_path = Path(args.path)
            if not target_path.exists():
                print(f"Error: Target path does not exist: {target_path}", file=sys.stderr)
                sys.exit(1)

            if target_path.is_file():
                results.append(scanner.scan_file(target_path))
            elif target_path.is_dir():
                results.extend(scanner.scan_directory(target_path, globs=args.globs))
        else:
            # Check if stdin is piped
            if not sys.stdin.isatty():
                stdin_content = sys.stdin.read()
                results.append(scanner.scan_text(stdin_content, target="<stdin>"))
            else:
                results.extend(scanner.scan_directory(Path("."), globs=args.globs))

        total_duration_ms = (time.perf_counter() - start_time) * 1000

        use_color = not args.no_color and sys.stdout.isatty()

        if args.json_output:
            data = {
                "total": len(results),
                "duration_ms": round(total_duration_ms, 2),
                "results": [r.to_dict() for r in results],
            }
            print(json.dumps(data, indent=2))
        else:
            _print_table(results, use_color=use_color)
            _print_summary(results, total_duration_ms, use_color=use_color)

        # Exit code evaluation
        has_dangerous = any(r.verdict == "dangerous" for r in results)
        has_suspicious = any(r.verdict == "suspicious" for r in results)

        if has_dangerous:
            sys.exit(2)
        elif has_suspicious:
            sys.exit(1)
        else:
            sys.exit(0)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
