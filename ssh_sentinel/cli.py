"""
CLI entry point for SSH Sentinel.

Provides a command-line interface with configurable detection thresholds,
file output, and JSON export. Supports .env file configuration.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional

from colorama import Fore

from .config import apply_config_to_detection, load_config
from .detection import detect_burst, detect_compromised, detect_suspicious
from .parser import parse_logs
from .report import build_json_report, build_text_report, print_colored_report


def create_parser() -> argparse.ArgumentParser:
    """Create the argument parser with all CLI options."""
    parser = argparse.ArgumentParser(
        prog="ssh-sentinel",
        description=(
            "SSH Sentinel — Analyze SSH authentication logs for brute-force "
            "attacks, burst activity, and compromise indicators."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  ssh-sentinel -i /var/log/auth.log\n"
            "  ssh-sentinel -i auth.log --window 120 --suspicious-threshold 5\n"
            "  ssh-sentinel -i auth.log -o report.txt --json report.json\n"
            "  ssh-sentinel -i auth.log --year 2025\n"
        ),
    )

    parser.add_argument(
        "-i", "--input",
        required=True,
        help="Path to the SSH authentication log file (required)",
    )
    parser.add_argument(
        "-o", "--output",
        help="Save the plain-text report to a file",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        help="Save the structured JSON report to a file",
    )
    parser.add_argument(
        "--window",
        type=int,
        default=None,
        help="Burst detection time window in seconds (default: 60, or from .env)",
    )
    parser.add_argument(
        "--suspicious-threshold",
        type=int,
        default=None,
        help="Minimum attempts to flag as suspicious (default: 3, or from .env)",
    )
    parser.add_argument(
        "--burst-threshold",
        type=int,
        default=None,
        help="Minimum burst count to include in report (default: 3, or from .env)",
    )
    parser.add_argument(
        "--year",
        type=int,
        default=None,
        help="Year to prepend to log timestamps (default: current year)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        default=False,
        help="Disable colored terminal output",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s 2.0.0",
    )

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """
    Main entry point. Returns 0 on success, non-zero on error.

    Args:
        argv: Command-line arguments (defaults to sys.argv[1:]).
    """
    parser = create_parser()

    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        return e.code if e.code is not None else 0

    # Validate input file
    input_path = Path(args.input)
    if not input_path.exists():
        print(Fore.RED + f"Error: Log file not found: {args.input}")
        print(Fore.YELLOW + "Hint: Provide a valid path with -i or --input")
        return 1

    if not input_path.is_file():
        print(Fore.RED + f"Error: Not a regular file: {args.input}")
        return 1

    try:
        input_path.open("r")
    except PermissionError:
        print(Fore.RED + f"Error: Permission denied reading: {args.input}")
        return 1

    # Load configuration (.env + env vars + CLI)
    cli_args_dict = {
        "suspicious_threshold": args.suspicious_threshold,
        "window": args.window,
        "burst_threshold": args.burst_threshold,
    }

    config = load_config(cli_args_dict)
    apply_config_to_detection(config)

    # Disable colors if requested
    if args.no_color:
        os.environ["ANSI_COLORS_DISABLED"] = "1"

    # Parse the log file
    try:
        counter, total_logs, success, failed, ip_table, login_history = (
            parse_logs(str(input_path), year=args.year)
        )
    except Exception as e:
        print(Fore.RED + f"Error parsing log file: {e}")
        return 1

    if total_logs == 0:
        print(Fore.YELLOW + "Warning: No SSH authentication events found in the log file.")
        print("The file may be empty, in a different format, or contain no login lines.")
        return 0

    # Run detection
    suspicious = detect_suspicious(counter, threshold=config["suspicious_threshold"])
    burst_results = detect_burst(ip_table, window_seconds=config["burst_window_seconds"])
    compromised = detect_compromised(login_history)

    # Print colored report to terminal
    print_colored_report(
        counter, total_logs, success, failed, suspicious,
        compromised, burst_results,
    )

    # Print burst detection summary with configured threshold
    print(Fore.CYAN + f"\n\nBURST DETECTION ({config['burst_window_seconds']}s Window)")
    print(Fore.CYAN + "=" * 50)

    found_burst = False
    for ip, burst in sorted(burst_results.items(), key=lambda x: x[1], reverse=True):
        if burst < config["burst_threshold"]:
            continue
        found_burst = True
        from .detection import burst_risk
        risk = burst_risk(burst)
        print(f"IP: {ip:<20} Burst Attempts: {burst:<4} Risk: {risk}")

    if not found_burst:
        print("No burst activity detected.")

    # Save text report
    if args.output:
        try:
            report_text = build_text_report(
                counter, total_logs, success, failed, suspicious,
                compromised, burst_results,
            )
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(report_text)
            print(Fore.GREEN + f"\nReport saved to: {args.output}")
        except (PermissionError, OSError) as e:
            print(Fore.RED + f"Error writing report file: {e}")
            return 1

    # Save JSON report
    if args.json_output:
        try:
            json_text = build_json_report(
                counter, total_logs, success, failed, suspicious,
                compromised, burst_results,
            )
            with open(args.json_output, "w", encoding="utf-8") as f:
                f.write(json_text)
            print(Fore.GREEN + f"JSON report saved to: {args.json_output}")
        except (PermissionError, OSError) as e:
            print(Fore.RED + f"Error writing JSON report file: {e}")
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
