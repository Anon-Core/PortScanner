"""Command-line interface — orchestrates a full scan from the terminal.

Run with::

    python -m app.cli --url example.com --ports 1-1024

The CLI resolves the URL, performs the scan, displays the results in the
terminal, and optionally exports them to a CSV file.
"""

from __future__ import annotations

import argparse
import logging
import sys

from app.display import display_results
from app.exporter import export_to_csv
from app.resolver import resolve_url
from app.scanner import scan_ports


def build_parser() -> argparse.ArgumentParser:
    """Build and return the argument parser for the CLI."""
    parser = argparse.ArgumentParser(
        prog="nmap-scanner",
        description="Resolve a URL to its IP, scan for open ports, and report results.",
    )
    parser.add_argument(
        "--url",
        required=True,
        help="URL or hostname to scan (e.g. example.com, https://example.com:8080).",
    )
    parser.add_argument(
        "--ports",
        default="1-1024",
        help="Port range in nmap syntax (default: 1-1024).",
    )
    parser.add_argument(
        "--csv",
        action="store_true",
        help="Export results to a CSV file in ./output/.",
    )
    parser.add_argument(
        "--csv-file",
        default="scan_results.csv",
        help="Filename for the CSV export (default: scan_results.csv).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug-level logging.",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    """Entry point for the CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    # --- Resolve URL --------------------------------------------------------
    try:
        target_ip = resolve_url(args.url)
    except Exception as exc:
        print(f"Error: could not resolve '{args.url}': {exc}", file=sys.stderr)
        sys.exit(1)

    print(f"Resolved {args.url} → {target_ip}")

    # --- Scan ports ---------------------------------------------------------
    try:
        results = scan_ports(target_ip, port_range=args.ports)
    except Exception as exc:
        print(f"Error: scan failed for {target_ip}: {exc}", file=sys.stderr)
        sys.exit(1)

    # --- Display results ----------------------------------------------------
    display_results(target_ip, results)

    # --- Optional CSV export ------------------------------------------------
    if args.csv:
        if results:
            try:
                csv_path = export_to_csv(results, filename=args.csv_file)
                print(f"Results exported to {csv_path}")
            except Exception as exc:
                print(f"Error: CSV export failed: {exc}", file=sys.stderr)
                sys.exit(1)
        else:
            print("No open ports found — CSV export skipped.")


if __name__ == "__main__":
    main()
