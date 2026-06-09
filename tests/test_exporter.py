"""Tests for app.exporter — CSV export functionality."""

from __future__ import annotations

import csv
import os
from pathlib import Path

import pytest

from app.exporter import CSV_COLUMNS, export_to_csv
from app.scanner import ScanResult


# ===========================================================================
# export_to_csv
# ===========================================================================


class TestExportToCsv:
    """Validate CSV file generation and content correctness."""

    def test_basic_export(self, tmp_path: Path) -> None:
        results = [
            ScanResult(
                port=22, state="open", service="ssh", protocol="tcp", banner="OpenSSH"
            ),
            ScanResult(
                port=80, state="open", service="http", protocol="tcp", banner="nginx"
            ),
        ]
        path = export_to_csv(results, filename="test.csv", output_dir=tmp_path)
        assert os.path.isfile(path)

    def test_csv_has_correct_columns(self, tmp_path: Path) -> None:
        results = [ScanResult(port=80, state="open", service="http")]
        path = export_to_csv(results, filename="cols.csv", output_dir=tmp_path)

        with open(path, newline="", encoding="utf-8-sig") as fh:
            reader = csv.reader(fh)
            header = next(reader)
        assert header == CSV_COLUMNS

    def test_csv_data_matches_results(self, tmp_path: Path) -> None:
        results = [
            ScanResult(
                port=22,
                state="open",
                service="ssh",
                protocol="tcp",
                banner="OpenSSH 8.9",
            ),
            ScanResult(
                port=443,
                state="open",
                service="https",
                protocol="tcp",
                banner="nginx 1.24",
            ),
        ]
        path = export_to_csv(results, filename="data.csv", output_dir=tmp_path)

        with open(path, newline="", encoding="utf-8-sig") as fh:
            rows = list(csv.DictReader(fh))

        assert len(rows) == 2
        assert rows[0]["port"] == "22"
        assert rows[0]["state"] == "open"
        assert rows[0]["service"] == "ssh"
        assert rows[0]["banner"] == "OpenSSH 8.9"
        assert rows[1]["port"] == "443"

    def test_empty_results_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="Cannot export an empty list"):
            export_to_csv([], filename="empty.csv", output_dir=tmp_path)

    def test_output_directory_created(self, tmp_path: Path) -> None:
        nested = tmp_path / "deep" / "nested" / "dir"
        results = [ScanResult(port=80, state="open", service="http")]
        path = export_to_csv(results, filename="nested.csv", output_dir=nested)
        assert os.path.isfile(path)
        assert nested.is_dir()

    def test_utf8_bom_present(self, tmp_path: Path) -> None:
        results = [ScanResult(port=80, state="open", service="http")]
        path = export_to_csv(results, filename="bom.csv", output_dir=tmp_path)

        with open(path, "rb") as fh:
            raw = fh.read(3)
        assert raw == b"\xef\xbb\xbf"  # UTF-8 BOM

    def test_banner_with_special_characters(self, tmp_path: Path) -> None:
        results = [
            ScanResult(
                port=80, state="open", service="http", banner='Apache, "v2.4"'
            ),
        ]
        path = export_to_csv(results, filename="special.csv", output_dir=tmp_path)

        with open(path, newline="", encoding="utf-8-sig") as fh:
            rows = list(csv.DictReader(fh))
        assert rows[0]["banner"] == 'Apache, "v2.4"'

    def test_sample_results_fixture(
        self, sample_results: list[ScanResult], tmp_path: Path
    ) -> None:
        """Verify that the shared fixture data exports correctly."""
        path = export_to_csv(
            sample_results, filename="fixture.csv", output_dir=tmp_path
        )

        with open(path, newline="", encoding="utf-8-sig") as fh:
            rows = list(csv.DictReader(fh))
        assert len(rows) == len(sample_results)
