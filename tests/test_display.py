"""Tests for app.display — terminal output formatting."""

from __future__ import annotations

import io

from app.display import display_results
from app.scanner import ScanResult


# ===========================================================================
# display_results
# ===========================================================================


class TestDisplayResults:
    """Validate the terminal display output."""

    def _capture(self, target_ip: str, results: list[ScanResult]) -> str:
        """Run display_results and return captured output as a string."""
        buf = io.StringIO()
        display_results(target_ip, results, file=buf)
        return buf.getvalue()

    def test_target_ip_displayed(self) -> None:
        output = self._capture("192.168.1.1", [])
        assert "192.168.1.1" in output

    def test_header_columns_present(self) -> None:
        output = self._capture("10.0.0.1", [])
        assert "PORT" in output
        assert "PROTOCOL" in output
        assert "STATE" in output
        assert "SERVICE" in output
        assert "BANNER" in output

    def test_no_open_ports_message(self) -> None:
        output = self._capture("10.0.0.1", [])
        assert "no open ports found" in output

    def test_single_result_displayed(self) -> None:
        results = [
            ScanResult(
                port=80, state="open", service="http", protocol="tcp", banner="nginx"
            )
        ]
        output = self._capture("10.0.0.1", results)
        assert "80" in output
        assert "open" in output
        assert "http" in output
        assert "nginx" in output

    def test_multiple_results_displayed(self, sample_results: list[ScanResult]) -> None:
        output = self._capture("10.0.0.1", sample_results)
        assert "22" in output
        assert "80" in output
        assert "443" in output
        assert "3306" in output

    def test_total_ports_count(self) -> None:
        results = [
            ScanResult(port=22, state="open", service="ssh"),
            ScanResult(port=80, state="open", service="http"),
            ScanResult(port=443, state="open", service="https"),
        ]
        output = self._capture("10.0.0.1", results)
        assert "Total open/filtered ports: 3" in output

    def test_zero_ports_count(self) -> None:
        output = self._capture("10.0.0.1", [])
        assert "Total open/filtered ports: 0" in output

    def test_separator_lines_present(self) -> None:
        output = self._capture("10.0.0.1", [])
        # The separator should appear at least twice (header + footer).
        assert output.count("----") >= 2
