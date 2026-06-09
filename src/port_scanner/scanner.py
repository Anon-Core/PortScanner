import csv
import socket
from urllib.parse import urlparse

def extract_host(url: str) -> str:
    if "://" not in url:
        url = f"http://{url}"
    parsed = urlparse(url)
    if not parsed.hostname:
        raise ValueError("Invalid URL")
    return parsed.hostname

def check_port(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False

def scan_ports(host: str, ports: list[int]) -> list[dict]:
    results = []
    try:
        socket.gethostbyname(host)
    except socket.gaierror as exc:
        raise ValueError(f"Host cannot be resolved: {host}") from exc

    for port in ports:
        results.append({
            "host": host,
            "port": port,
            "status": "open" if check_port(host, port) else "closed",
        })
    return results

def save_csv(results: list[dict], filename: str) -> None:
    with open(filename, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=["host", "port", "status"])
        writer.writeheader()
        writer.writerows(results)