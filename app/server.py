"""Asynchronous FastAPI + uvicorn server exposing a /scan endpoint.

The server accepts a URL or hostname, resolves it to an IP address, runs an
nmap port scan asynchronously (so the event loop is not blocked), and returns
the results as a JSON response.  There is also a lightweight ``/health``
endpoint for operational monitoring.

The application is designed to be started with::

    uvicorn app.server:app --host 0.0.0.0 --port 8000

Typical JSON response from ``/scan?url=example.com``::

    {
        "target": "93.184.216.34",
        "url": "example.com",
        "port_range": "1-1024",
        "scan_results": [
            {
                "port": 80,
                "protocol": "tcp",
                "state": "open",
                "service": "http",
                "banner": "nginx"
            }
        ],
        "total_ports": 1
    }
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query

from app.exporter import export_to_csv
from app.resolver import resolve_url
from app.scanner import ScanResult, scan_ports_async

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Lifespan handler — runs startup/shutdown logic for the FastAPI app."""
    logger.info("nmap-scanner server starting up.")
    yield
    logger.info("nmap-scanner server shutting down.")


app = FastAPI(
    title="nmap-scanner",
    version="1.0.0",
    description="Asynchronous port scanning service powered by python-nmap and uvicorn.",
    lifespan=lifespan,
)


@app.get("/health")
async def health_check() -> dict[str, str]:
    """Return a simple health status payload.

    This endpoint can be used by load-balancers or monitoring tools to verify
    that the service is responsive.
    """
    return {"status": "healthy"}


@app.get("/scan")
async def scan_endpoint(
    url: str = Query(..., description="URL or hostname to scan"),
    port_range: str = Query("1-1024", description="Port range (nmap syntax)"),
    export_csv: bool = Query(False, description="Also export results to CSV"),
) -> dict:
    """Trigger a port scan and return the results as JSON.

    The endpoint resolves the given *url* to an IP address, runs an
    asynchronous nmap scan over the specified *port_range*, and returns a
    structured JSON payload.  If *export_csv* is ``True``, the results are
    additionally written to a CSV file and the file path is included in the
    response.

    Args:
        url: The target URL or hostname to resolve and scan.
        port_range: Port specification in nmap syntax (default ``1-1024``).
        export_csv: Whether to also persist results as a CSV file.

    Returns:
        A JSON-compatible dictionary with scan results.

    Raises:
        HTTPException: 422 if URL resolution fails, 500 for scan errors.
    """
    # --- Resolve URL --------------------------------------------------------
    try:
        target_ip = resolve_url(url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid URL: {exc}") from exc
    except Exception as exc:
        raise HTTPException(
            status_code=422, detail=f"Could not resolve URL: {exc}"
        ) from exc

    # --- Scan ports ---------------------------------------------------------
    try:
        results: list[ScanResult] = await scan_ports_async(target_ip, port_range)
    except Exception as exc:
        logger.exception("Scan failed for %s", target_ip)
        raise HTTPException(
            status_code=500, detail=f"Scan failed: {exc}"
        ) from exc

    # --- Build response -----------------------------------------------------
    scan_data = [
        {
            "port": r.port,
            "protocol": r.protocol,
            "state": r.state,
            "service": r.service,
            "banner": r.banner,
        }
        for r in results
    ]

    response: dict = {
        "target": target_ip,
        "url": url,
        "port_range": port_range,
        "scan_results": scan_data,
        "total_ports": len(results),
    }

    # --- Optional CSV export ------------------------------------------------
    if export_csv and results:
        try:
            csv_path = export_to_csv(
                results,
                filename=f"scan_{target_ip.replace('.', '_')}.csv",
            )
            response["csv_file"] = csv_path
        except Exception as exc:
            logger.warning("CSV export failed: %s", exc)

    return response
