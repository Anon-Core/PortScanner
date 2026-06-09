# nmap-scanner

Asynchronous port scanning service built with **python-nmap** and **uvicorn**. Resolve URLs to IPs, scan for open ports, export results to CSV, and serve everything through a FastAPI HTTP endpoint.

---

## Features

| Feature | Description |
|---|---|
| **URL Resolution** | Accepts full URLs, hostnames, or raw IPs and resolves to IPv4 |
| **Port Scanning** | Uses python-nmap with service version detection (`-sV -T4`) |
| **CSV Export** | Writes structured CSV with columns: port, protocol, state, service, banner |
| **Terminal Display** | Prints a formatted, column-aligned table with summary |
| **Async Server** | FastAPI + uvicorn endpoint (`/scan`) returning JSON |
| **CI Pipeline** | GitHub Actions workflow with Ruff linting, mypy, pytest on Python 3.11–3.13 |
| **CLI** | Full command-line interface with `--url`, `--ports`, `--csv` flags |

---

## Project Structure

```
nmap-scanner/
├── .github/
│   └── workflows/
│       └── ci.yml              # GitHub Actions CI pipeline
├── app/
│   ├── __init__.py
│   ├── __main__.py             # python -m app.cli entry
│   ├── cli.py                  # CLI orchestration
│   ├── resolver.py             # URL → IP resolution
│   ├── scanner.py              # nmap port scanning (sync + async)
│   ├── exporter.py             # CSV export
│   ├── display.py              # Terminal table display
│   └── server.py               # FastAPI + uvicorn server
├── tests/
│   ├── __init__.py
│   ├── conftest.py             # Shared fixtures
│   ├── test_resolver.py        # URL resolution tests
│   ├── test_scanner.py         # Port scanning tests
│   ├── test_exporter.py        # CSV export tests
│   ├── test_display.py         # Terminal display tests
│   └── test_server.py          # API endpoint tests
├── pyproject.toml              # Project config, dependencies, tool settings
└── README.md
```

---

## Quick Start

### Prerequisites

- Python 3.11+
- [nmap](https://nmap.org/) installed on the system (`sudo apt install nmap` on Debian/Ubuntu)
- [uv](https://docs.astral.sh/uv/) (recommended) or pip

### Install

```bash
# Clone and enter the project
cd nmap-scanner

# Install with uv (recommended)
uv sync --dev

# Or with pip
pip install -e ".[dev]"
```

### Run the CLI

```bash
# Scan a host (default ports 1-1024)
uv run python -m app.cli --url example.com

# Custom port range + CSV export
uv run python -m app.cli --url example.com --ports 80,443,8080 --csv

# Verbose logging
uv run python -m app.cli --url example.com --verbose
```

### Run the Server

```bash
# Start uvicorn
uv run uvicorn app.server:app --host 0.0.0.0 --port 8000 --reload

# In another terminal, trigger a scan
curl "http://localhost:8000/scan?url=example.com&port_range=1-1024"

# With CSV export
curl "http://localhost:8000/scan?url=example.com&export_csv=true"

# Health check
curl "http://localhost:8000/health"
```

### Run Tests

```bash
uv run pytest -v

# With coverage
uv run pytest --cov=app --cov-report=term-missing
```

---

## API Reference

### `GET /health`

Returns service health status.

**Response:**
```json
{"status": "healthy"}
```

### `GET /scan`

Triggers a port scan and returns JSON results.

**Query Parameters:**

| Parameter | Type | Default | Description |
|---|---|---|---|
| `url` | string | *required* | URL or hostname to scan |
| `port_range` | string | `1-1024` | Port range in nmap syntax |
| `export_csv` | boolean | `false` | Also export results to CSV |

**Response:**
```json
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
      "banner": "nginx 1.24.0"
    }
  ],
  "total_ports": 1,
  "csv_file": "/abs/path/output/scan_93_184_216_34.csv"
}
```

---

## CI Pipeline

The GitHub Actions workflow (`.github/workflows/ci.yml`) runs on every push and PR to `main` or `develop`:

1. **Lint** — Ruff linter + formatter check, mypy type checking
2. **Test** — pytest with coverage on Python 3.11, 3.12, and 3.13
3. **Build** — Verifies the package builds cleanly

---

## License

MIT
