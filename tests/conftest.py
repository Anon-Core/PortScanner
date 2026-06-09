"""Pytest configuration and shared fixtures for the test suite."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from app.scanner import ScanResult


# ---------------------------------------------------------------------------
# Sample scan results used across multiple test modules
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_results() -> list[ScanResult]:
    """Return a representative list of ScanResult objects for testing."""
    return [
        ScanResult(
            port=22, state="open", service="ssh", protocol="tcp", banner="OpenSSH 8.9"
        ),
        ScanResult(
            port=80, state="open", service="http", protocol="tcp", banner="nginx 1.24.0"
        ),
        ScanResult(
            port=443, state="open", service="https", protocol="tcp", banner="nginx 1.24.0"
        ),
        ScanResult(
            port=3306, state="open", service="mysql", protocol="tcp", banner="MySQL 8.0.35"
        ),
    ]


@pytest.fixture
def single_result() -> ScanResult:
    """Return a single ScanResult for minimal tests."""
    return ScanResult(port=80, state="open", service="http", protocol="tcp", banner="Apache")


# ---------------------------------------------------------------------------
# nmap mock helpers
# ---------------------------------------------------------------------------


def _make_nmap_mock(scan_data: dict) -> MagicMock:
    """Create a MagicMock that mimics an nmap.PortScanner instance.

    *scan_data* is a dict of the form::

        {
            "192.168.1.1": {
                "tcp": {
                    22: {"state": "open", "name": "ssh", ...},
                    80: {"state": "open", "name": "http", ...},
                }
            }
        }

    Returns a MagicMock whose ``scan()``, ``all_hosts()``, and item-access
    patterns behave like a real PortScanner object.
    """
    nm = MagicMock()

    # Build host mock objects upfront.
    host_mocks: dict[str, MagicMock] = {}
    for host, proto_data in scan_data.items():
        host_obj = MagicMock()

        # Build per-protocol mock objects with port data.
        proto_mocks: dict[str, dict] = {}
        for proto, ports in proto_data.items():
            proto_mocks[proto] = ports

        host_obj.__getitem__ = MagicMock(side_effect=lambda key, _pm=proto_mocks: _pm[key])
        host_obj.all_protocols.return_value = list(proto_data.keys())
        host_mocks[host] = host_obj

    nm.__getitem__ = MagicMock(side_effect=lambda key, _hm=host_mocks: _hm[key])
    nm.all_hosts.return_value = list(scan_data.keys())
    nm.scan.return_value = None

    return nm
