from port_scanner.scanner import extract_host

def test_extract_host_https():
    assert extract_host("https://example.com") == "example.com"

def test_extract_host_plain():
    assert extract_host("example.com") == "example.com"