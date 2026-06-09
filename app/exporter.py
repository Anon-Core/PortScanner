"""CSV export module — writes scan results to a well-structured CSV file.

Each row in the exported CSV corresponds to a single port result and contains
the columns: ``port``, ``protocol``, ``state``, ``service``, and ``banner``.
The file is written with a UTF-8 BOM so that spreadsheet applications (e.g.
Microsoft Excel) correctly detect the encoding when opening the file.

Typical usage example::

    from app.scanner import ScanResult
    from app.exporter import export_to_csv

    results = [ScanResult(80, "open", "http", "tcp", "nginx")]
    path = export_to_csv(results, "scan_output.csv")
    print(f"Saved to {path}")
"""

from __future__ import annotations

import csv
import logging
import os
from pathlib import Path

from app.scanner import ScanResult

logger = logging.getLogger(__name__)

# Column headers for the CSV output.
CSV_COLUMNS = ["port", "protocol", "state", "service", "banner"]

# Default output directory for scan results.
DEFAULT_OUTPUT_DIR = Path("output")


def export_to_csv(
    results: list[ScanResult],
    filename: str = "scan_results.csv",
    output_dir: str | Path | None = None,
) -> str:
    """Write *results* to a CSV file and return the absolute file path.

    The function creates the output directory if it does not already exist.
    A UTF-8 BOM (``\\ufeff``) is prepended so that tools like Excel open the
    file with the correct encoding.

    Args:
        results: A list of :class:`ScanResult` objects to serialise.
        filename: Name of the CSV file (default ``scan_results.csv``).
        output_dir: Directory in which to write the file.  Defaults to
            ``./output``.  The directory is created automatically.

    Returns:
        The absolute path to the written CSV file.

    Raises:
        ValueError: If *results* is empty.
    """
    if not results:
        raise ValueError("Cannot export an empty list of scan results.")

    directory = Path(output_dir) if output_dir else DEFAULT_OUTPUT_DIR
    directory.mkdir(parents=True, exist_ok=True)

    filepath = directory / filename

    with open(filepath, "w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_COLUMNS)

        for result in results:
            writer.writerow([
                result.port,
                result.protocol,
                result.state,
                result.service,
                result.banner,
            ])

    abs_path = os.path.abspath(filepath)
    logger.info("Exported %d result(s) to %s", len(results), abs_path)
    return abs_path
