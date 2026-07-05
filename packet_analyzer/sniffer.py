"""
sniffer.py – Main entry point
Live terminal dashboard showing captured packets + security alerts.
Usage:
    sudo python sniffer.py                  # sniff all interfaces
    sudo python sniffer.py -i eth0          # specific interface
    sudo python sniffer.py -f "tcp port 80" # BPF filter
    sudo python sniffer.py --demo           # run without root (replay demo packets)
"""

import argparse
import os
import sys
import time
import threading
from collections import Counter, deque
from datetime import datetime

from scapy.all import sniff, conf
from scapy.layers.inet import IP, TCP, UDP, ICMP
try:
    from scapy.layers.http import HTTP
    conf.verb = 0
except Exception:
    pass

from parser import parse_packet
from logger import log_packet, inspect

# ── ANSI colours ──────────────────────────────────────────────────────────────
R  = "\033[0m"
B  = "\033[1m"
DIM = "\033[2m"
RED    = "\033[91m"
GRN    = "\033[92m"
YEL    = "\033[93m"
CYN    = "\033[96m"
MAG    = "\033[95m"
WHT    = "\033[97m"
BLU    = "\033[94m"

PROTO_COLOR = {
    "TCP":  CYN,
    "UDP":  GRN,
    "ICMP": YEL,
    "HTTP": MAG,
}

# ── Shared state (thread-safe via GIL for simple counters) ───────────────────
stats = Counter()           # protocol → count
total_bytes = [0]
recent: deque = deque(maxlen=12)   # last N parsed packets for display
alerts: deque = deque(maxlen=6)    # last N alert messages
lock = threading.Lock()
start_time = time.time()


# ── Packet callback ───────────────────────────────────────────────────────────

def handle_packet(pkt):
    parsed = parse_packet(pkt)
    if parsed is None:
        return

    with lock:
        stats[parsed["protocol"]] += 1
        stats["TOTAL"] += 1
        total_bytes[0] += parsed.get("length") or 0
        recent.append(parsed)

    log_packet(parsed)

    new_alerts = inspect(parsed)
    if new_alerts:
        with lock:
            for a in new_alerts:
                alerts.append(a)


# ── Display ───────────────────────────────────────────────────────────────────

def clear():
    os.system("clear" if os.name != "nt" else "cls")


def elapsed() -> str:
    s = int(time.time() - start_time)
    return f"{s//3600:02d}:{(s%3600)//60:02d}:{s%60:02d}"


def render():
    """Redraw the dashboard."""
    clear()
    width = 72
    line  = "─" * width

    # Header
    print(f"{B}{CYN}{'━' * width}{R}")
    print(f"{B}{CYN}  🔍  Network Packet Analyzer{R}  {DIM}│  session {elapsed()}{R}")
    print(f"{B}{CYN}{'━' * width}{R}")

    # Stats bar
    total = stats["TOTAL"]
    mb    = total_bytes[0] / 1_048_576
    print(f"\n  {B}Total packets:{R} {WHT}{total:>6}{R}   "
          f"{B}Data:{R} {WHT}{mb:.2f} MB{R}   "
          f"{B}Alerts:{R} {(RED if alerts else GRN)}{len(alerts)}{R}\n")

    # Protocol breakdown
    print(f"  {DIM}Protocol breakdown:{R}")
    for proto in ("TCP", "UDP", "ICMP", "HTTP"):
        count  = stats[proto]
        pct    = count / total * 100 if total else 0
        bar    = "█" * int(pct / 4)
        color  = PROTO_COLOR.get(proto, WHT)
        print(f"  {color}{proto:>6}{R}  {bar:<25} {count:>5}  ({pct:5.1f}%)")

    # Recent packets table
    print(f"\n  {DIM}{line[:68]}{R}")
    hdr = f"  {'TIME':12}  {'PROTO':6}  {'SRC IP':16}  {'DST IP':16}  DETAIL"
    print(f"{DIM}{hdr}{R}")
    print(f"  {DIM}{line[:68]}{R}")

    with lock:
        snapshot = list(recent)

    for p in reversed(snapshot[-12:]):
        proto   = p["protocol"]
        color   = PROTO_COLOR.get(proto, WHT)
        ts      = p["timestamp"].split(" ")[1][:12]
        src     = p["src_ip"][:16]
        dst     = p["dst_ip"][:16]
        detail  = _detail_str(p)
        print(f"  {DIM}{ts}{R}  {color}{proto:6}{R}  {src:16}  {dst:16}  {DIM}{detail}{R}")

    # Alerts panel
    if alerts:
        print(f"\n  {RED}{B}⚠  SECURITY ALERTS{R}")
        print(f"  {DIM}{line[:68]}{R}")
        with lock:
            for a in list(alerts):
                print(f"  {RED}▶{R} {a}")

    print(f"\n  {DIM}Press Ctrl+C to stop capture  │  Logs → logs/{R}")


def _detail_str(p: dict) -> str:
    d = p.get("details", {})
    proto = p["protocol"]
    if proto in ("TCP", "HTTP"):
        flags = ",".join(d.get("flags", []))
        sport = d.get("src_port", "")
        dport = d.get("dst_port", "")
        if proto == "HTTP":
            method = d.get("method") or d.get("status_code", "")
            path   = d.get("path") or d.get("reason", "")
            return f"{method} {path}"[:40]
        return f":{sport} → :{dport}  [{flags}]"
    if proto == "UDP":
        return f":{d.get('src_port')} → :{d.get('dst_port')}  len={d.get('length')}"
    if proto == "ICMP":
        return d.get("type_name", "")
    return ""


def display_loop(interval: float = 1.0):
    while True:
        render()
        time.sleep(interval)


# ── Demo mode (no root needed) ────────────────────────────────────────────────

def run_demo():
    """Replay fake packets so the tool can be demoed without root/live traffic."""
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.packet import Raw

    print(f"{YEL}Running in DEMO mode — replaying synthetic packets{R}\n")
    time.sleep(1)

    demo_packets = [
        IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=54321, dport=80, flags="S"),
        IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=54321, dport=80, flags="SA"),
        IP(src="10.0.0.5",     dst="8.8.8.8")        / UDP(sport=12345, dport=53) / Raw(b"\x00" * 30),
        IP(src="192.168.1.1",  dst="192.168.1.10")   / ICMP(type=8, code=0),
        IP(src="192.168.1.10", dst="192.168.1.1")    / ICMP(type=0, code=0),
        IP(src="172.16.0.99",  dst="10.10.0.1")      / TCP(sport=9999, dport=443, flags="S"),
        IP(src="172.16.0.99",  dst="10.10.0.1")      / TCP(sport=9999, dport=8080, flags="S"),
        IP(src="172.16.0.99",  dst="10.10.0.1")      / TCP(sport=9999, dport=22,   flags="S"),
    ]
    # Simulate port scan — many SYN packets from same source
    for port in range(1, 20):
        demo_packets.append(
            IP(src="10.9.8.7", dst="192.168.1.10") / TCP(sport=55000, dport=port, flags="S")
        )

    for pkt in demo_packets:
        handle_packet(pkt)
        time.sleep(0.18)

    time.sleep(60)  # keep dashboard alive


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(description="Network Packet Analyzer")
    ap.add_argument("-i", "--iface",  default=None, help="Network interface (default: all)")
    ap.add_argument("-f", "--filter", default=None, help="BPF filter string e.g. 'tcp port 80'")
    ap.add_argument("--demo", action="store_true",  help="Run in demo mode (no root required)")
    ap.add_argument("--count", type=int, default=0, help="Stop after N packets (0 = infinite)")
    args = ap.parse_args()

    # Start live dashboard in background thread
    display_thread = threading.Thread(target=display_loop, daemon=True)
    display_thread.start()

    try:
        if args.demo:
            run_demo()
        else:
            if os.geteuid() != 0:
                print(f"{RED}Error: packet capture requires root privileges.{R}")
                print(f"Run with: {B}sudo python sniffer.py{R}  or use {B}--demo{R} flag.")
                sys.exit(1)

            sniff(
                iface=args.iface,
                filter=args.filter or "",
                prn=handle_packet,
                store=False,
                count=args.count or 0,
            )
    except KeyboardInterrupt:
        print(f"\n\n{GRN}Capture stopped.{R}  Logs saved to {B}logs/{R}\n")


if __name__ == "__main__":
    main()
