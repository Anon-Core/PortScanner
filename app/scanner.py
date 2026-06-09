"""Port scanning module — wraps python-nmap to perform efficient port scans.

This module provides both synchronous and asynchronous interfaces for scanning
a target host.  The synchronous :func:`scan_ports` is the core implementation,
while :func:`scan_ports_async` offloads the blocking call to a thread so it
can be awaited inside an ``asyncio`` event loop (e.g. inside a *uvicorn*
handler) without blocking the server.

The scanner returns a list of :class:`ScanResult` dataclass objects, one per
open or filtered port discovered.

Typical usage example::

    from app.scanner import scan_ports

    results = scan_ports("192.168.1.1", "1-1024")
    for r in results:
        print(r.port, r.state, r.service)
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

import nmap  # python-nmap

logger = logging.getLogger(__name__)


@dataclass
class ScanResult:
    """Structured representation of a single port's scan outcome.

    Attributes:
        port: The TCP/UDP port number.
        state: The state reported by nmap (e.g. ``open``, ``filtered``).
        service: The service name guessed by nmap (e.g. ``http``, ``ssh``).
        protocol: The transport protocol (default ``tcp``).
        banner: Optional banner or version string grabbed by nmap.
    """

    port: int
    state: str
    service: str
    protocol: str = "tcp"
    banner: str = ""


def scan_ports(
    target_ip: str,
    port_range: str = "1-1024",
    arguments: str = "-sV -T4",
) -> list[ScanResult]:
    """Scan *target_ip* for open/filtered ports using python-nmap.

    The function runs ``nmap`` with the given *port_range* and *arguments*.
    The default arguments (``-sV -T4``) enable service version detection at a
    moderately aggressive timing level, balancing speed and accuracy.

    Only results whose state is ``open`` or ``open|filtered`` are included in
    the returned list by default.  All other states are discarded to keep the
    output focused on actionable findings.

    Args:
        target_ip: The IPv4 address to scan.  Must be a valid, reachable IP.
        port_range: Port specification string accepted by nmap
            (e.g. ``"1-1024"``, ``"80,443"``, ``"1-65535"``).
        arguments: Extra flags passed directly to the nmap binary.

    Returns:
        A list of :class:`ScanResult` objects sorted by port number.

    Raises:
        nmap.PortScannerError: If nmap is not installed or the scan command
            fails to execute.
        ValueError: If *target_ip* is empty.
    """
    if not target_ip or not target_ip.strip():
        raise ValueError("Target IP must not be empty.")

    nm = nmap.PortScanner()
    logger.info(
        "Starting nmap scan on %s (ports: %s, args: %s)",
        target_ip,
        port_range,
        arguments,
    )

    nm.scan(hosts=target_ip, ports=port_range, arguments=arguments)

    results: list[ScanResult] = []

    if target_ip not in nm.all_hosts():
        logger.warning(
            "Host %s not found in scan results — host may be down.", target_ip
        )
        return results

    for proto in nm[target_ip].all_protocols():
        for port in sorted(nm[target_ip][proto].keys()):
            port_info = nm[target_ip][proto][port]
            state = port_info.get("state", "unknown")

            # Only include ports that are open or potentially open.
            if state not in {"open", "open|filtered"}:
                continue

            service = port_info.get("name", "unknown")
            banner = port_info.get("version", "")
            product = port_info.get("product", "")
            extrainfo = port_info.get("extrainfo", "")

            # Assemble a rich banner string when version info is available.
            banner_parts = [p for p in (product, extrainfo) if p]
            if banner_parts and not banner:
                banner = " ".join(banner_parts)
            elif banner_parts and banner:
                banner = f"{banner} ({' '.join(banner_parts)})"

            results.append(
                ScanResult(
                    port=port,
                    state=state,
                    service=service,
                    protocol=proto,
                    banner=banner,
                )
            )

    logger.info("Scan complete — %d open/filtered port(s) found.", len(results))
    return results


async def scan_ports_async(
    target_ip: str,
    port_range: str = "1-1024",
    arguments: str = "-sV -T4",
) -> list[ScanResult]:
    """Asynchronous wrapper around :func:`scan_ports`.

    This runs the synchronous nmap scan in a separate thread via
    :func:`asyncio.to_thread` so that the calling asyncio event loop is not
    blocked while nmap is executing — which can take several seconds for large
    port ranges.

    Args:
        target_ip: The IPv4 address to scan.
        port_range: Port specification string accepted by nmap.
        arguments: Extra flags passed directly to the nmap binary.

    Returns:
        A list of :class:`ScanResult` objects sorted by port number.
    """
    return await asyncio.to_thread(scan_ports, target_ip, port_range, arguments)
