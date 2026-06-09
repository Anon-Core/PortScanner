"""Tests for app.resolver — URL hostname extraction and DNS resolution."""

from __future__ import annotations

import socket
from unittest.mock import patch

import pytest

from app.resolver import _extract_hostname, resolve_url


# ===========================================================================
# _extract_hostname
# ===========================================================================


class TestExtractHostname:
    """Validate hostname extraction from various URL formats."""

    def test_full_url_with_scheme(self) -> None:
        assert _extract_hostname("https://example.com/path") == "example.com"

    def test_http_url_with_port(self) -> None:
        assert _extract_hostname("http://example.com:8080/path") == "example.com"

    def test_bare_hostname(self) -> None:
        assert _extract_hostname("example.com") == "example.com"

    def test_hostname_with_port(self) -> None:
        assert _extract_hostname("example.com:443") == "example.com"

    def test_ip_address(self) -> None:
        assert _extract_hostname("192.168.1.1") == "192.168.1.1"

    def test_ip_address_with_port(self) -> None:
        assert _extract_hostname("192.168.1.1:8080") == "192.168.1.1"

    def test_url_with_path_and_query(self) -> None:
        assert (
            _extract_hostname("https://example.com:9000/api/v1?token=abc")
            == "example.com"
        )

    def test_empty_string_raises(self) -> None:
        with pytest.raises(ValueError, match="must not be empty"):
            _extract_hostname("")

    def test_whitespace_only_raises(self) -> None:
        with pytest.raises(ValueError, match="must not be empty"):
            _extract_hostname("   ")

    def test_strips_whitespace(self) -> None:
        assert _extract_hostname("  example.com  ") == "example.com"

    def test_bare_hostname_with_trailing_slash(self) -> None:
        assert _extract_hostname("example.com/") == "example.com"


# ===========================================================================
# resolve_url
# ===========================================================================


class TestResolveUrl:
    """Validate DNS resolution behaviour of resolve_url."""

    def test_ip_address_returned_directly(self) -> None:
        """A raw IPv4 address should be returned without a DNS lookup."""
        assert resolve_url("192.168.1.1") == "192.168.1.1"

    def test_ip_from_url(self) -> None:
        """An IP embedded in a URL should be extracted and returned."""
        assert resolve_url("http://192.168.1.1:8080") == "192.168.1.1"

    @patch("app.resolver.socket.getaddrinfo")
    def test_hostname_resolved(self, mock_gai: pytest.Mock) -> None:
        """A hostname should be resolved to its first IPv4 address."""
        mock_gai.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        ]
        result = resolve_url("example.com")
        assert result == "93.184.216.34"

    @patch("app.resolver.socket.getaddrinfo")
    def test_dns_failure_raises_gaierror(self, mock_gai: pytest.Mock) -> None:
        """A DNS failure should propagate as socket.gaierror."""
        mock_gai.side_effect = socket.gaierror("Name or service not known")
        with pytest.raises(socket.gaierror):
            resolve_url("nonexistent.invalid.domain.xyz")

    @patch("app.resolver.socket.getaddrinfo")
    def test_no_ipv4_raises_runtime_error(self, mock_gai: pytest.Mock) -> None:
        """If only IPv6 results are returned, RuntimeError should be raised."""
        mock_gai.return_value = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0)),
        ]
        with pytest.raises(RuntimeError, match="No IPv4 address"):
            resolve_url("ipv6-only.example.com")

    def test_empty_input_raises_value_error(self) -> None:
        with pytest.raises(ValueError):
            resolve_url("")

    @patch("app.resolver.socket.getaddrinfo")
    def test_url_with_scheme_and_path(self, mock_gai: pytest.Mock) -> None:
        mock_gai.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 0)),
        ]
        result = resolve_url("https://example.com:443/api")
        assert result == "10.0.0.1"
        mock_gai.assert_called_once_with("example.com", None, socket.AF_INET)
