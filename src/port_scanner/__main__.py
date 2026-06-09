from port_scanner.scanner import extract_host, scan_ports, save_csv

url = input("URL: ")
host = extract_host(url)
ports = [22, 80, 443]

results = scan_ports(host, ports)

for row in results:
    print(f"{row['host']} {row['port']} {row['status']}")

save_csv(results, "results.csv")
print("CSV generated")