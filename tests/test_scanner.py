"""Tests for app.scanner — port scanning logic."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from app.scanner import ScanResult, scan_ports, scan_ports_async
from tests.conftest import _make_nmap_mock


# ===========================================================================
# ScanResult dataclass
# ===========================================================================


class TestScanResult:
    """Verify ScanResult instantiation and defaults."""

    def test_default_protocol_is_tcp(self) -> None:
        r = ScanResult(port=80, state="open", service="http")
        assert r.protocol == "tcp"

    def test_default_banner_is_empty(self) -> None:
        r = ScanResult(port=22, state="open", service="ssh")
        assert r.banner == ""

    def test_full_initialization(self) -> None:
        r = ScanResult(
            port=443, state="open", service="https", protocol="tcp", banner="nginx"
        )
        assert r.port == 443
        assert r.state == "open"
        assert r.service == "https"
        assert r.protocol == "tcp"
        assert r.banner == "nginx"


# ===========================================================================
# scan_ports — synchronous scanning
# ===========================================================================


class TestScanPorts:
    """Validate the synchronous scan_ports function."""

    def test_empty_ip_raises(self) -> None:
        with pytest.raises(ValueError, match="must not be empty"):
            scan_ports("")

    def test_whitespace_ip_raises(self) -> None:
        with pytest.raises(ValueError, match="must not be empty"):
            scan_ports("   ")

    @patch("app.scanner.nmap.PortScanner")
    def test_open_ports_returned(self, mock_port_scanner: pytest.Mock) -> None:
        scan_data = {
            "192.168.1.1": {
                "tcp": {
                    22: {
                        "state": "open",
                        "name": "ssh",
                        "version": "OpenSSH 8.9",
                        "product": "OpenSSH",
                        "extrainfo": "Ubuntu",
                    },
                    80: {
                        "state": "open",
                        "name": "http",
                        "version": "",
                        "product": "nginx",
                        "extrainfo": "1.24",
                    },
                }
            }
        }
        nm = _make_nmap_mock(scan_data)
        mock_port_scanner.return_value = nm

        results = scan_ports("192.168.1.1", "1-1024")
        assert len(results) == 2
        assert results[0].port == 22
        assert results[1].port == 80

    @patch("app.scanner.nmap.PortScanner")
    def test_closed_ports_excluded(self, mock_port_scanner: pytest.Mock) -> None:
        scan_data = {
            "10.0.0.1": {
                "tcp": {
                    22: {
                        "state": "open",
                        "name": "ssh",
                        "version": "",
                        "product": "",
                        "extrainfo": "",
                    },
                    25: {
                        "state": "closed",
                        "name": "smtp",
                        "version": "",
                        "product": "",
                        "extrainfo": "",
                    },
                }
            }
        }
        nm = _make_nmap_mock(scan_data)
        mock_port_scanner.return_value = nm

        results = scan_ports("10.0.0.1")
        assert len(results) == 1
        assert results[0].port == 22

    @patch("app.scanner.nmap.PortScanner")
    def test_host_not_in_results_returns_empty(
        self, mock_port_scanner: pytest.Mock
    ) -> None:
        nm = MagicMock()
        nm.scan.return_value = None
        nm.all_hosts.return_value = []  # Host not found
        mock_port_scanner.return_value = nm

        results = scan_ports("192.168.99.99")
        assert results == []

    @patch("app.scanner.nmap.PortScanner")
    def test_results_sorted_by_port(self, mock_port_scanner: pytest.Mock) -> None:
        scan_data = {
            "10.0.0.1": {
                "tcp": {
                    443: {
                        "state": "open",
                        "name": "https",
                        "version": "",
                        "product": "",
                        "extrainfo": "",
                    },
                    80: {
                        "state": "open",
                        "name": "http",
                        "version": "",
                        "product": "",
                        "extrainfo": "",
                    },
                    22: {
                        "state": "open",
                        "name": "ssh",
                        "version": "",
                        "product": "",
                        "extrainfo": "",
                    },
                }
            }
        }
        nm = _make_nmap_mock(scan_data)
        mock_port_scanner.return_value = nm

        results = scan_ports("10.0.0.1")
        port_numbers = [r.port for r in results]
        assert port_numbers == sorted(port_numbers)

    @patch("app.scanner.nmap.PortScanner")
    def test_banner_assembled_from_product_and_extrainfo(
        self, mock_port_scanner: pytest.Mock
    ) -> None:
        scan_data = {
            "10.0.0.1": {
                "tcp": {
                    80: {
                        "state": "open",
                        "name": "http",
                        "version": "",
                        "product": "Apache httpd",
                        "extrainfo": "2.4.57",
                    },
                }
            }
        }
        nm = _make_nmap_mock(scan_data)
        mock_port_scanner.return_value = nm

        results = scan_ports("10.0.0.1")
        assert results[0].banner == "Apache httpd 2.4.57"

    @patch("app.scanner.nmap.PortScanner")
    def test_open_filtered_included(self, mock_port_scanner: pytest.Mock) -> None:
        scan_data = {
            "10.0.0.1": {
                "tcp": {
                    53: {
                        "state": "open|filtered",
                        "name": "domain",
                        "version": "",
                        "product": "",
                        "extrainfo": "",
                    },
                }
            }
        }
        nm = _make_nmap_mock(scan_data)
        mock_port_scanner.return_value = nm

        results = scan_ports("10.0.0.1")
        assert len(results) == 1
        assert results[0].state == "open|filtered"


# ===========================================================================
# scan_ports_async
# ===========================================================================


class TestScanPortsAsync:
    """Validate the asynchronous wrapper."""

    @pytest.mark.asyncio
    @patch("app.scanner.scan_ports")
    async def test_async_delegates_to_sync(self, mock_sync: pytest.Mock) -> None:
        mock_sync.return_value = [
            ScanResult(
                port=80, state="open", service="http", protocol="tcp", banner=""
            ),
        ]
        results = await scan_ports_async("10.0.0.1", "80")
        assert len(results) == 1
        assert results[0].port == 80
        mock_sync.assert_called_once_with("10.0.0.1", "80", "-sV -T4")

    @pytest.mark.asyncio
    @patch("app.scanner.scan_ports")
    async def test_async_empty_results(self, mock_sync: pytest.Mock) -> None:
        mock_sync.return_value = []
        results = await scan_ports_async("10.0.0.1", "1-1024")
        assert results == []
