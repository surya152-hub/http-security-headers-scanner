"""
Main Module

This is the CLI entry point for the HTTP Security Headers Scanner.
It handles command-line argument parsing, input validation, and
orchestrates the complete scanning workflow.

Functions:
    main: Entry point that parses arguments and runs the CLI.
    build_parser: Constructs the argument parser with all options.
    run_scan: Orchestrates the full scan pipeline.
"""

import argparse
import sys
import time
from typing import List, Optional

from src import __version__
from src.validator import validate_url
from src.scanner import scan_url
from src.checker import check_headers
from src.scorer import calculate_score
from src.reporter import generate_report
from src.display import display_banner, display_results
from src.exceptions import ScannerError


def build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser with all CLI options.

    Defines all command-line arguments and options that the scanner
    accepts, including the target URL, output directory, and
    behavior flags.

    Returns:
        Configured ArgumentParser instance.
    """
    parser = argparse.ArgumentParser(
        prog="header-scanner",
        description=(
            "HTTP Security Headers Scanner - Analyze websites for "
            "missing or misconfigured security headers."
        ),
        epilog=(
            "Examples:\n"
            "  python -m src.main https://example.com\n"
            "  python -m src.main example.com --output-dir ./reports\n"
            "  python -m src.main https://example.com -v -o ./reports\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "-V", "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    parser.add_argument(
        "url",
        help="Target URL to scan (e.g., https://example.com)",
    )

    parser.add_argument(
        "-o", "--output-dir",
        default="reports",
        metavar="DIR",
        help="Directory to save reports (default: reports/)",
    )

    parser.add_argument(
        "-f", "--format",
        choices=["txt", "json"],
        default="txt",
        help="Report format: txt or json (default: txt)",
    )

    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output with detailed information",
    )

    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Suppress all output except errors",
    )

    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored terminal output",
    )

    parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=10,
        metavar="SECONDS",
        help="Request timeout in seconds (default: 10)",
    )

    parser.add_argument(
        "--no-follow-redirects",
        action="store_true",
        help="Do not follow HTTP redirects",
    )

    return parser


def run_scan(
    url: str,
    output_dir: str = "reports",
    fmt: str = "txt",
    timeout: int = 10,
    follow_redirects: bool = True,
    verbose: bool = False,
    quiet: bool = False,
) -> int:
    """Orchestrate the full scanning workflow.

    Executes the complete pipeline:
    1. Validate URL
    2. Send HTTP request
    3. Check security headers
    4. Calculate score
    5. Display results
    6. Generate report

    Args:
        url: The URL to scan.
        output_dir: Directory for report output.
        fmt: Report format (txt or json).
        timeout: Request timeout in seconds.
        follow_redirects: Whether to follow HTTP redirects.
        verbose: Enable verbose output.
        quiet: Suppress non-error output.

    Returns:
        Exit code (0 for success, 1 for error).
    """
    # Step 1: Validate URL
    try:
        validated_url = validate_url(url)
    except ScannerError as e:
        print(f"Error: {e.message}", file=sys.stderr)
        return 1

    if verbose and not quiet:
        print(f"Target: {validated_url}")
        print()

    # Step 2: Send HTTP request
    try:
        scan_start = time.time()
        response = scan_url(
            validated_url,
            timeout=timeout,
            follow_redirects=follow_redirects,
        )
        scan_duration_ms = (time.time() - scan_start) * 1000
    except ScannerError as e:
        print(f"Error: {e.message}", file=sys.stderr)
        return 1

    # Step 3: Check security headers
    header_results = check_headers(response["headers"])

    # Step 4: Calculate score
    score_result = calculate_score(header_results)

    # Step 5: Display results
    if not quiet:
        display_results(
            url=validated_url,
            header_results=header_results,
            score_result=score_result,
        )

    # Step 6: Generate report
    report_path = generate_report(
        url=validated_url,
        header_results=header_results,
        score_result=score_result,
        scan_duration_ms=scan_duration_ms,
        output_dir=output_dir,
        fmt=fmt,
    )

    if not quiet:
        print(f"\n  Report saved to: {report_path}")

    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """Entry point for the CLI application.

    Parses command-line arguments and initiates the scanning
    workflow. Handles top-level exceptions and provides
    user-friendly error messages.

    Args:
        argv: Command-line arguments (defaults to sys.argv[1:]).

    Returns:
        Exit code (0 for success, 1 for error).
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    # Disable colors if requested
    if args.no_color:
        import src.display as display_mod
        display_mod.USE_COLOR = False

    return run_scan(
        url=args.url,
        output_dir=args.output_dir,
        fmt=args.format,
        timeout=args.timeout,
        follow_redirects=not args.no_follow_redirects,
        verbose=args.verbose,
        quiet=args.quiet,
    )


if __name__ == "__main__":
    sys.exit(main())
