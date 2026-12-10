"""WebSec Forge komut satiri arayuzu (CLI)."""

import argparse
from pathlib import Path
import sys
from typing import Sequence

from websecforge.http_client import DEFAULT_TIMEOUT
from websecforge.reporting.reporter import (
    HAS_RICH,
    print_banner,
    print_console_report,
    print_summary,
    save_report,
)
from websecforge.scanner import scan_targets

if HAS_RICH:
    from rich.progress import (
        BarColumn,
        MofNCompleteColumn,
        Progress,
        SpinnerColumn,
        TextColumn,
        TimeElapsedColumn,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="websecforge",
        description="WebSec Forge - HTTP security header, TLS, HTML, and configuration analyzer.",
    )
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "-u",
        "--url",
        action="append",
        help="Target URL to scan (can be specified multiple times).",
    )
    target_group.add_argument(
        "-f",
        "--file",
        type=Path,
        help="Path to a text file containing target URLs (one per line).",
    )
    parser.add_argument(
        "--probe-cors",
        action="store_true",
        help="Enable active CORS origin reflection probes (use only on authorized targets).",
    )
    parser.add_argument(
        "--discover",
        action="store_true",
        help="Check /.well-known/security.txt and exposed /.git/HEAD or /.env (authorized targets only).",
    )
    parser.add_argument(
        "--no-tls",
        action="store_true",
        help="Skip direct SSL/TLS certificate and protocol checks.",
    )
    parser.add_argument(
        "--no-html",
        action="store_true",
        help="Skip HTML checks (SRI, mixed content, insecure forms).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=5,
        help="Maximum concurrent workers for multi-target scans (default: 5).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"HTTP request timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification.",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Hide the startup ASCII banner.",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress banner, progress bar, and console tables (useful with --output).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Optional output file path to save the report.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "md", "html"),
        default="json",
        help="Report file format when --output is provided (default: json).",
    )
    return parser


def _load_targets(args: argparse.Namespace) -> list[str]:
    if args.url:
        return list(args.url)
    file_path: Path = args.file
    if not file_path.is_file():
        raise FileNotFoundError(f"Target file not found: {file_path}")
    return [
        line.strip()
        for line in file_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        targets = _load_targets(args)
    except OSError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    if not targets:
        print("Error: No target URLs provided.", file=sys.stderr)
        return 2

    check_tls = not args.no_tls
    check_html = not args.no_html

    if not args.quiet and not args.no_banner:
        print_banner(
            target_count=len(targets),
            probe_cors=args.probe_cors,
            discover=args.discover,
            check_tls=check_tls,
            check_html=check_html,
        )

    if HAS_RICH and not args.quiet:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            transient=True,
        ) as progress:
            task_id = progress.add_task("[cyan]Scanning targets...", total=len(targets))
            results = scan_targets(
                targets,
                probe_cors=args.probe_cors,
                check_tls=check_tls,
                check_html=check_html,
                discover=args.discover,
                timeout=args.timeout,
                verify=not args.insecure,
                max_workers=args.workers,
                on_result=lambda _res: progress.advance(task_id),
            )
    else:
        results = scan_targets(
            targets,
            probe_cors=args.probe_cors,
            check_tls=check_tls,
            check_html=check_html,
            discover=args.discover,
            timeout=args.timeout,
            verify=not args.insecure,
            max_workers=args.workers,
        )

    if not args.quiet:
        print_console_report(results)
        print_summary(results)

    if args.output:
        saved_path = save_report(results, args.output, fmt=args.format)
        print(f"Report saved to: {saved_path}")

    has_errors = any(not result.ok for result in results)
    return 1 if has_errors else 0


if __name__ == "__main__":
    sys.exit(main())
