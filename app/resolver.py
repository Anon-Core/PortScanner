"""URL resolution module — resolves a hostname or URL to its IP address.

This module handles the extraction of a hostname from a full URL and performs
DNS resolution to obtain the corresponding IPv4 address.  It validates input
thoroughly and raises descriptive errors when resolution fails or the input
is malformed.

Typical usage example::

    from app.resolver import resolve_url

    ip = resolve_url("https://example.com:8080/path")
    print(ip)  # '93.184.216.34'
"""

from __future__ import annotations

import re
import socket
from urllib.parse import urlparse


def _extract_hostname(raw: str) -> str:
    """Extract the hostname portion from a raw URL or bare hostname string.

    The function is tolerant of several input shapes:
      * Full URL with scheme  → ``https://example.com/path``
      * Host:port             → ``example.com:8080``
      * Bare hostname         → ``example.com``
      * Bare IP address       → ``192.168.1.1``

    Args:
        raw: A URL string, hostname, or IP address.

    Returns:
        The extracted hostname (without port or path).

    Raises:
        ValueError: If *raw* is empty or contains no recognisable hostname.
    """
    if not raw or not raw.strip():
        raise ValueError("Input URL/hostname must not be empty.")

    raw = raw.strip()

    # If the string contains a scheme (http:// or https://), let urlparse do
    # the heavy lifting.
    if "://" in raw:
        parsed = urlparse(raw)
        hostname = parsed.hostname
    else:
        # Strip any trailing path after the first slash.
        hostname = raw.split("/")[0]

    # Remove a trailing port specification (e.g. ":8080").
    hostname = re.sub(r":\d+$", "", hostname)

    if not hostname:
        raise ValueError(f"Could not extract a valid hostname from '{raw}'.")

    return hostname


def resolve_url(raw: str) -> str:
    """Resolve a URL or hostname string to its first IPv4 address.

    The function first extracts the hostname using :func:`_extract_hostname`,
    then performs a DNS lookup via :func:`socket.getaddrinfo`.  Only IPv4
    addresses are considered; the first match is returned.

    Args:
        raw: A URL string, hostname, or IP address.

    Returns:
        The resolved IPv4 address as a string.

    Raises:
        ValueError: If the input is empty or hostname extraction fails.
        socket.gaierror: If DNS resolution fails for the extracted hostname.
        RuntimeError: If no IPv4 address can be found for the hostname.
    """
    hostname = _extract_hostname(raw)

    # If the hostname is already a valid IPv4 address, return it directly.
    try:
        socket.inet_aton(hostname)
        return hostname
    except OSError:
        pass  # Not a raw IP — proceed with DNS resolution.

    # Perform DNS resolution, requesting only IPv4 addresses.
    addr_infos = socket.getaddrinfo(hostname, None, socket.AF_INET)

    for family, _type, _proto, _canonname, sockaddr in addr_infos:
        if family == socket.AF_INET:
            return sockaddr[0]

    raise RuntimeError(f"No IPv4 address found for hostname '{hostname}'.")
