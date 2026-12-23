"""
Experiment 8 - Automating IoT Device Scanning and Vulnerability Assessment using Shodan.

Usage:
    python3 iot_scanner.py "port:23 country:IN"
    python3 iot_scanner.py --host 8.8.8.8

Replace SHODAN_API_KEY with your key (do NOT commit a real key).
Search filters (port:/country:/net:) need a member/academic account; --host works on free.
"""
import csv
import sys
import shodan

SHODAN_API_KEY = 'your_shodan_api_key'   # paste your key here
DEFAULT_QUERY = "port:23 country:IN"
REPORT_FILE = "shodan_report.csv"

RISKY_PORTS = {
    21: "FTP open: disable it or replace with SFTP; FTP sends credentials in clear text.",
    22: "SSH open: use key-based auth, disable root login, change default credentials.",
    23: "Telnet open: DISABLE Telnet (unencrypted, Mirai botnet target); use SSH instead.",
    80: "HTTP open: enable HTTPS and redirect HTTP; change default web-admin password.",
    161: "SNMP open: disable SNMPv1/v2, use SNMPv3, change default community strings.",
    445: "SMB open: block from internet (EternalBlue/WannaCry risk); patch Windows.",
    554: "RTSP (camera stream) open: require authentication, don't expose to internet.",
    1883: "MQTT open without TLS: enable authentication and TLS (port 8883).",
    1900: "UPnP open: disable UPnP on router; it can be abused for DDoS and port mapping.",
    3389: "RDP open: put behind VPN, enable NLA, patch BlueKeep (CVE-2019-0708).",
    5900: "VNC open: require strong password, tunnel over SSH/VPN.",
    8080: "Alternate HTTP / admin panel open: restrict access and change default creds.",
    502: "Modbus (industrial control) exposed: isolate ICS devices from the internet.",
    47808: "BACnet (building automation) exposed: isolate from the internet.",
}

DEFAULT_CRED_HINTS = ("default password", "admin:admin", "login: admin", "password:1234")


def get_recommendations(port, vulns, banner, product):
    recs = []
    if port in RISKY_PORTS:
        recs.append(RISKY_PORTS[port])
    if vulns:
        recs.append(f"{len(vulns)} known CVE(s) found: update firmware/software immediately.")
    if any(h in banner.lower() for h in DEFAULT_CRED_HINTS):
        recs.append("Banner mentions default credentials: change them now.")
    if product:
        recs.append(f"Check vendor advisories for '{product}' and keep it patched.")
    if not recs:
        recs.append("No obvious issues; keep firmware updated and close unused ports.")
    recs.append("General: place IoT devices on a separate VLAN behind a firewall.")
    return recs


def risk_level(port, vulns):
    if vulns or port in (23, 445, 3389, 502, 47808):
        return "HIGH"
    if port in RISKY_PORTS:
        return "MEDIUM"
    return "LOW"


def to_record(match):
    vulns = match.get("vulns", [])
    if isinstance(vulns, dict):   # Shodan returns vulns as a dict {CVE: info}
        vulns = list(vulns.keys())
    port = match.get("port", "N/A")
    banner = match.get("data", "") or ""
    product = match.get("product", "")
    return {
        "ip": match.get("ip_str", "N/A"),
        "port": port,
        "hostnames": ", ".join(match.get("hostnames", [])) or "N/A",
        "org": match.get("org", "N/A"),
        "country": (match.get("location") or {}).get("country_name", "N/A"),
        "product": product or "N/A",
        "vulns": vulns,
        "risk": risk_level(port, vulns),
        "recommendations": get_recommendations(port, vulns, banner, product),
        "banner": banner.strip()[:200],
    }


def search_devices(api, query):
    """Search Shodan (filters like net:/port: need a member/academic account)."""
    results = api.search(query)
    print(f"Results found: {results['total']}")
    return [to_record(m) for m in results["matches"]]


def lookup_host(api, ip):
    """Look up a single IP (works on free accounts)."""
    host = api.host(ip)
    records = []
    for service in host.get("data", []):
        service.setdefault("ip_str", host.get("ip_str", ip))
        service.setdefault("hostnames", host.get("hostnames", []))
        service.setdefault("org", host.get("org", "N/A"))
        if "vulns" not in service and host.get("vulns"):
            service["vulns"] = host["vulns"]
        records.append(to_record(service))
    print(f"Open services found on {ip}: {len(records)}")
    return records


def print_report(records):
    for r in records:
        print(f"IP: {r['ip']}")
        print(f"Hostnames: {r['hostnames']}")
        print(f"Organization: {r['org']}")
        print(f"Country: {r['country']}")
        print(f"Port: {r['port']}  Product: {r['product']}")
        print(f"Banner: {r['banner'][:100]}")
        print(f"Vulnerabilities: {', '.join(r['vulns']) if r['vulns'] else 'None'}")
        print(f"Risk Level: {r['risk']}")
        print("Security Recommendations:")
        for rec in r["recommendations"]:
            print(f"  - {rec}")
        print("-" * 50)


def export_csv(records, filename=REPORT_FILE):
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["IP", "Port", "Hostnames", "Organization", "Country",
                         "Product", "Vulnerabilities", "Risk Level", "Recommendations"])
        for r in records:
            writer.writerow([r["ip"], r["port"], r["hostnames"], r["org"], r["country"],
                             r["product"], ", ".join(r["vulns"]) or "None", r["risk"],
                             " | ".join(r["recommendations"])])
    print(f"\nReport saved to {filename}")


def print_summary(records):
    high = sum(r["risk"] == "HIGH" for r in records)
    med = sum(r["risk"] == "MEDIUM" for r in records)
    low = sum(r["risk"] == "LOW" for r in records)
    print("\n===== SUMMARY =====")
    print(f"Total services           : {len(records)}")
    print(f"Unique IPs               : {len({r['ip'] for r in records})}")
    print(f"HIGH / MEDIUM / LOW risk  : {high} / {med} / {low}")


def main():
    api = shodan.Shodan(SHODAN_API_KEY)
    args = sys.argv[1:]
    try:
        if args[:1] == ["--host"] and len(args) > 1:
            records = lookup_host(api, args[1])
        else:
            query = args[0] if args else DEFAULT_QUERY
            print(f"Searching Shodan for: {query}")
            records = search_devices(api, query)
    except shodan.APIError as e:
        print(f"Error: {e}")
        return

    if not records:
        print("No devices found.")
        return

    print_report(records)
    export_csv(records)
    print_summary(records)


if __name__ == "__main__":
    main()
