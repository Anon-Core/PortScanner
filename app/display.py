"""Terminal display module — renders scan results in a readable summary.

The primary function :func:`display_results` prints a formatted table to
*stdout* showing each port's number, protocol, state, service, and banner.
A summary line at the end reports the total count of open ports discovered.

The display logic is intentionally kept free of side-effects beyond printing,
which makes it straightforward to unit-test by capturing stdout.

Typical usage example::

    from app.scanner import ScanResult
    from app.display import display_results

    results = [ScanResult(22, "open", "ssh", "tcp", "OpenSSH 8.9")]
    display_results("192.168.1.1", results)
"""

from __future__ import annotations

import sys
from typing import TextIO

from app.scanner import ScanResult

# Widths for each column in the terminal table.
_COL_WIDTHS = {
    "port": 8,
    "protocol": 10,
    "state": 16,
    "service": 16,
    "banner": 40,
}

# Horizontal separator line.
_SEPARATOR = "-" * sum(_COL_WIDTHS.values())


def _format_row(values: dict[str, str]) -> str:
    """Build a single formatted row string from column values."""
    parts = []
    for col, width in _COL_WIDTHS.items():
        val = values.get(col, "")
        parts.append(str(val).ljust(width))
    return "  ".join(parts)


def display_results(
    target_ip: str,
    results: list[ScanResult],
    file: TextIO | None = None,
) -> None:
    """Print a formatted scan summary to the terminal.

    The output consists of a header block (target IP), a columnar table of
    results, and a final summary line.  Each row shows the port number,
    protocol, state, service name, and any banner/version information.

    Args:
        target_ip: The IP address that was scanned (displayed in the header).
        results: A list of :class:`ScanResult` objects to display.
        file: An optional file-like object to write to instead of *sys.stdout*.
            This parameter exists primarily to facilitate testing.
    """
    out = file or sys.stdout

    header_values = {
        "port": "PORT",
        "protocol": "PROTOCOL",
        "state": "STATE",
        "service": "SERVICE",
        "banner": "BANNER",
    }

    out.write("\n")
    out.write(f"  Scan Results for {target_ip}\n")
    out.write(f"  {_SEPARATOR}\n")
    out.write(f"  {_format_row(header_values)}\n")
    out.write(f"  {_SEPARATOR}\n")

    if not results:
        out.write("  (no open ports found)\n")
    else:
        for r in results:
            row_values = {
                "port": str(r.port),
                "protocol": r.protocol,
                "state": r.state,
                "service": r.service,
                "banner": r.banner,
            }
            out.write(f"  {_format_row(row_values)}\n")

    out.write(f"  {_SEPARATOR}\n")
    out.write(f"  Total open/filtered ports: {len(results)}\n")
    out.write("\n")
