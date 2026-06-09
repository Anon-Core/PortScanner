"""Tests for app.server — FastAPI / uvicorn endpoint integration."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.scanner import ScanResult
from app.server import app


@pytest.fixture
def client() -> TestClient:
    """Return a synchronous test client for the FastAPI application."""
    return TestClient(app)


# ===========================================================================
# /health endpoint
# ===========================================================================


class TestHealthEndpoint:
    """Validate the /health endpoint."""

    def test_health_returns_200(self, client: TestClient) -> None:
        response = client.get("/health")
        assert response.status_code == 200

    def test_health_payload(self, client: TestClient) -> None:
        response = client.get("/health")
        assert response.json() == {"status": "healthy"}


# ===========================================================================
# /scan endpoint
# ===========================================================================


class TestScanEndpoint:
    """Validate the /scan endpoint."""

    def test_scan_requires_url_param(self, client: TestClient) -> None:
        response = client.get("/scan")
        assert response.status_code == 422  # Missing required parameter

    @patch("app.server.scan_ports_async", new_callable=AsyncMock)
    @patch("app.server.resolve_url")
    def test_scan_success(
        self,
        mock_resolve: pytest.Mock,
        mock_scan: pytest.Mock,
        client: TestClient,
    ) -> None:
        mock_resolve.return_value = "93.184.216.34"
        mock_scan.return_value = [
            ScanResult(
                port=80, state="open", service="http", protocol="tcp", banner="nginx"
            ),
            ScanResult(
                port=443, state="open", service="https", protocol="tcp", banner="nginx"
            ),
        ]

        response = client.get("/scan?url=example.com&port_range=1-1024")

        assert response.status_code == 200
        data = response.json()
        assert data["target"] == "93.184.216.34"
        assert data["url"] == "example.com"
        assert data["total_ports"] == 2
        assert len(data["scan_results"]) == 2
        assert data["scan_results"][0]["port"] == 80

    @patch("app.server.resolve_url")
    def test_scan_resolution_failure(
        self, mock_resolve: pytest.Mock, client: TestClient
    ) -> None:
        mock_resolve.side_effect = ValueError("Invalid URL")

        response = client.get("/scan?url=!!!invalid")
        assert response.status_code == 422

    @patch("app.server.scan_ports_async", new_callable=AsyncMock)
    @patch("app.server.resolve_url")
    def test_scan_empty_results(
        self,
        mock_resolve: pytest.Mock,
        mock_scan: pytest.Mock,
        client: TestClient,
    ) -> None:
        mock_resolve.return_value = "10.0.0.1"
        mock_scan.return_value = []

        response = client.get("/scan?url=example.com")
        assert response.status_code == 200
        data = response.json()
        assert data["total_ports"] == 0
        assert data["scan_results"] == []

    @patch("app.server.scan_ports_async", new_callable=AsyncMock)
    @patch("app.server.resolve_url")
    def test_scan_with_csv_export(
        self,
        mock_resolve: pytest.Mock,
        mock_scan: pytest.Mock,
        client: TestClient,
    ) -> None:
        mock_resolve.return_value = "10.0.0.1"
        mock_scan.return_value = [
            ScanResult(port=22, state="open", service="ssh", protocol="tcp", banner=""),
        ]

        response = client.get("/scan?url=example.com&export_csv=true")
        assert response.status_code == 200
        data = response.json()
        assert "csv_file" in data

    @patch("app.server.scan_ports_async", new_callable=AsyncMock)
    @patch("app.server.resolve_url")
    def test_scan_json_structure(
        self,
        mock_resolve: pytest.Mock,
        mock_scan: pytest.Mock,
        client: TestClient,
    ) -> None:
        mock_resolve.return_value = "10.0.0.1"
        mock_scan.return_value = [
            ScanResult(
                port=80, state="open", service="http", protocol="tcp", banner="Apache 2.4"
            ),
        ]

        response = client.get("/scan?url=example.com")
        data = response.json()

        # Validate all expected top-level keys exist.
        for key in ("target", "url", "port_range", "scan_results", "total_ports"):
            assert key in data, f"Missing key: {key}"

        # Validate scan result structure.
        result = data["scan_results"][0]
        for key in ("port", "protocol", "state", "service", "banner"):
            assert key in result, f"Missing key in scan result: {key}"

    @patch("app.server.scan_ports_async", new_callable=AsyncMock)
    @patch("app.server.resolve_url")
    def test_scan_custom_port_range(
        self,
        mock_resolve: pytest.Mock,
        mock_scan: pytest.Mock,
        client: TestClient,
    ) -> None:
        mock_resolve.return_value = "10.0.0.1"
        mock_scan.return_value = []

        response = client.get("/scan?url=example.com&port_range=80,443")
        assert response.status_code == 200
        data = response.json()
        assert data["port_range"] == "80,443"
