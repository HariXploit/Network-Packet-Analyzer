"""
analyze_logs.py – Offline log analysis utility
Reads captured JSONL logs and prints summary statistics + top talkers.

Usage:
    python analyze_logs.py                    # analyze latest log
    python analyze_logs.py logs/traffic_X.jsonl
"""

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

R   = "\033[0m"
B   = "\033[1m"
DIM = "\033[2m"
CYN = "\033[96m"
YEL = "\033[93m"
GRN = "\033[92m"
RED = "\033[91m"
WHT = "\033[97m"


def load_log(path: Path) -> list[dict]:
    records = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return records


def analyze(records: list[dict]):
    if not records:
        print("No records found.")
        return

    total   = len(records)
    protos  = Counter(r["protocol"] for r in records)
    src_ips = Counter(r["src_ip"]   for r in records)
    dst_ips = Counter(r["dst_ip"]   for r in records)
    total_b = sum(r.get("length") or 0 for r in records)

    # Ports
    tcp_ports = Counter()
    for r in records:
        if r["protocol"] in ("TCP", "HTTP"):
            tcp_ports[r["details"].get("dst_port")] += 1

    # Suspicious: sources hitting many distinct ports
    port_map: dict[str, set] = defaultdict(set)
    for r in records:
        if r["protocol"] == "TCP":
            port_map[r["src_ip"]].add(r["details"].get("dst_port"))

    print(f"\n{B}{CYN}══ Log Analysis Report ══{R}")
    print(f"  File:    {sys.argv[1] if len(sys.argv) > 1 else 'latest'}")
    print(f"  Packets: {WHT}{total}{R}   Data: {WHT}{total_b/1_048_576:.2f} MB{R}")

    print(f"\n{B}Protocol Breakdown:{R}")
    for proto, count in protos.most_common():
        print(f"  {CYN}{proto:8}{R} {count:>6}  ({count/total*100:.1f}%)")

    print(f"\n{B}Top 10 Source IPs:{R}")
    for ip, count in src_ips.most_common(10):
        print(f"  {ip:20} {count:>5} packets")

    print(f"\n{B}Top 10 Destination IPs:{R}")
    for ip, count in dst_ips.most_common(10):
        print(f"  {ip:20} {count:>5} packets")

    print(f"\n{B}Top 10 Destination TCP Ports:{R}")
    for port, count in tcp_ports.most_common(10):
        svc = _well_known(port)
        print(f"  :{str(port):8} {svc:10} {count:>5} packets")

    print(f"\n{B}{YEL}Potential Port Scanners (>10 unique dst ports):{R}")
    found = False
    for ip, ports in sorted(port_map.items(), key=lambda x: -len(x[1])):
        if len(ports) > 10:
            print(f"  {RED}{ip:20}{R}  {len(ports)} unique ports")
            found = True
    if not found:
        print(f"  {GRN}None detected{R}")

    print()


def _well_known(port) -> str:
    m = {80: "http", 443: "https", 22: "ssh", 21: "ftp",
         25: "smtp", 53: "dns",  3306: "mysql", 5432: "postgres",
         8080: "http-alt", 23: "telnet"}
    return m.get(port, "")


if __name__ == "__main__":
    logs_dir = Path("logs")
    if len(sys.argv) > 1:
        path = Path(sys.argv[1])
    else:
        files = sorted(logs_dir.glob("traffic_*.jsonl"))
        if not files:
            print("No log files found in logs/")
            sys.exit(1)
        path = files[-1]
        print(f"Using latest log: {path}")

    records = load_log(path)
    analyze(records)
