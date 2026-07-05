"""
logger.py – Traffic logger + suspicious-pattern detector
Writes all captured packets to a JSONL log and flags anomalies.
"""

import json
import logging
import os
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path


# ── Configuration ─────────────────────────────────────────────────────────────

LOGS_DIR = Path("logs")
LOGS_DIR.mkdir(exist_ok=True)

_session_ts = datetime.now().strftime("%Y%m%d_%H%M%S")
TRAFFIC_LOG  = LOGS_DIR / f"traffic_{_session_ts}.jsonl"
ALERT_LOG    = LOGS_DIR / f"alerts_{_session_ts}.log"

# Thresholds
PORT_SCAN_WINDOW_SEC  = 10    # seconds to look back
PORT_SCAN_THRESHOLD   = 15    # unique dst ports from same src → alert
SYN_FLOOD_WINDOW_SEC  = 5
SYN_FLOOD_THRESHOLD   = 50    # SYN packets from same src → alert
ICMP_FLOOD_THRESHOLD  = 30    # ICMP packets from same src in window
LARGE_PAYLOAD_BYTES   = 5000  # single-packet payload alert


# ── Logging setup ──────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    handlers=[
        logging.FileHandler(ALERT_LOG),
        logging.StreamHandler(),          # also echo to console
    ],
)
alert_log = logging.getLogger("alerts")


# ── State for heuristics ──────────────────────────────────────────────────────

# src_ip → deque of (timestamp, dst_port)  for port-scan detection
_port_scan_tracker: dict[str, deque] = defaultdict(deque)
# src_ip → deque of timestamps  for SYN-flood detection
_syn_flood_tracker: dict[str, deque]  = defaultdict(deque)
# src_ip → deque of timestamps  for ICMP-flood detection
_icmp_flood_tracker: dict[str, deque] = defaultdict(deque)
# Track already-alerted pairs to avoid duplicate spam  (src_ip, alert_type)
_alerted: set[tuple] = set()


# ── Public API ────────────────────────────────────────────────────────────────

def log_packet(parsed: dict) -> None:
    """Append parsed packet dict to the JSONL traffic log."""
    with open(TRAFFIC_LOG, "a") as f:
        f.write(json.dumps(parsed) + "\n")


def inspect(parsed: dict) -> list[str]:
    """
    Run all heuristic checks on a parsed packet dict.
    Returns a (possibly empty) list of alert strings.
    """
    alerts = []
    proto   = parsed.get("protocol", "")
    src_ip  = parsed.get("src_ip", "")
    details = parsed.get("details", {})
    now     = datetime.now()

    # 1 – Port scan detection (TCP only, many distinct dst ports)
    if proto == "TCP":
        dst_port = details.get("dst_port")
        if dst_port:
            q = _port_scan_tracker[src_ip]
            cutoff = now - timedelta(seconds=PORT_SCAN_WINDOW_SEC)
            q.append((now, dst_port))
            _trim(q, cutoff)
            unique_ports = {p for _, p in q}
            if len(unique_ports) >= PORT_SCAN_THRESHOLD:
                key = (src_ip, "port_scan")
                if key not in _alerted:
                    _alerted.add(key)
                    msg = (f"PORT SCAN detected from {src_ip} — "
                           f"{len(unique_ports)} unique ports in {PORT_SCAN_WINDOW_SEC}s")
                    alert_log.warning(msg)
                    alerts.append(msg)

        # 2 – SYN flood detection
        flags = details.get("flags", [])
        if "SYN" in flags and "ACK" not in flags:
            q = _syn_flood_tracker[src_ip]
            cutoff = now - timedelta(seconds=SYN_FLOOD_WINDOW_SEC)
            q.append(now)
            _trim(q, cutoff)
            if len(q) >= SYN_FLOOD_THRESHOLD:
                key = (src_ip, "syn_flood")
                if key not in _alerted:
                    _alerted.add(key)
                    msg = (f"SYN FLOOD detected from {src_ip} — "
                           f"{len(q)} SYN packets in {SYN_FLOOD_WINDOW_SEC}s")
                    alert_log.warning(msg)
                    alerts.append(msg)

    # 3 – ICMP flood
    if proto == "ICMP":
        q = _icmp_flood_tracker[src_ip]
        cutoff = now - timedelta(seconds=PORT_SCAN_WINDOW_SEC)
        q.append(now)
        _trim(q, cutoff)
        if len(q) >= ICMP_FLOOD_THRESHOLD:
            key = (src_ip, "icmp_flood")
            if key not in _alerted:
                _alerted.add(key)
                msg = (f"ICMP FLOOD detected from {src_ip} — "
                       f"{len(q)} ICMP packets in {PORT_SCAN_WINDOW_SEC}s")
                alert_log.warning(msg)
                alerts.append(msg)

    # 4 – Unusually large payload
    pkt_len = parsed.get("length", 0) or 0
    if pkt_len > LARGE_PAYLOAD_BYTES:
        msg = (f"LARGE PAYLOAD: {src_ip} → {parsed.get('dst_ip')} "
               f"({proto}, {pkt_len} bytes)")
        alert_log.info(msg)
        alerts.append(msg)

    return alerts


def reset_alert_state() -> None:
    """Clear heuristic state (call between test runs)."""
    _port_scan_tracker.clear()
    _syn_flood_tracker.clear()
    _icmp_flood_tracker.clear()
    _alerted.clear()


# ── Internal ──────────────────────────────────────────────────────────────────

def _trim(q: deque, cutoff: datetime) -> None:
    """Remove entries older than cutoff from a deque of (timestamp, ...) or timestamp."""
    while q:
        head = q[0]
        ts = head[0] if isinstance(head, tuple) else head
        if ts < cutoff:
            q.popleft()
        else:
            break
