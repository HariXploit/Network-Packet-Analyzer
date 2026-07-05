"""
parser.py – Packet parsing layer
Parses raw Scapy packets into clean Python dicts for TCP, UDP, ICMP, HTTP.
"""

from datetime import datetime
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
from scapy.packet import Raw


def parse_packet(pkt) -> dict | None:
    """
    Parse a Scapy packet into a structured dict.
    Returns None if the packet has no IP layer (e.g. ARP, non-IP).
    """
    if not pkt.haslayer(IP):
        return None

    ip = pkt[IP]
    base = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "src_ip":    ip.src,
        "dst_ip":    ip.dst,
        "ttl":       ip.ttl,
        "length":    ip.len,
        "protocol":  None,
        "details":   {},
    }

    # ── TCP ──────────────────────────────────────────────────────────────
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        flags = _decode_tcp_flags(tcp.flags)
        base["protocol"] = "TCP"
        base["details"] = {
            "src_port": tcp.sport,
            "dst_port": tcp.dport,
            "seq":      tcp.seq,
            "ack":      tcp.ack,
            "flags":    flags,
            "window":   tcp.window,
        }

        # ── HTTP (inside TCP) ─────────────────────────────────────────
        if pkt.haslayer(HTTPRequest):
            req = pkt[HTTPRequest]
            base["protocol"] = "HTTP"
            base["details"].update({
                "http_type":   "REQUEST",
                "method":      _decode_field(req.Method),
                "host":        _decode_field(req.Host),
                "path":        _decode_field(req.Path),
                "user_agent":  _decode_field(req.fields.get("User-Agent")),
            })
        elif pkt.haslayer(HTTPResponse):
            res = pkt[HTTPResponse]
            base["protocol"] = "HTTP"
            base["details"].update({
                "http_type":   "RESPONSE",
                "status_code": _decode_field(res.Status_Code),
                "reason":      _decode_field(res.Reason_Phrase),
                "content_type": _decode_field(res.fields.get("Content-Type")),
            })

    # ── UDP ──────────────────────────────────────────────────────────────
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        base["protocol"] = "UDP"
        base["details"] = {
            "src_port": udp.sport,
            "dst_port": udp.dport,
            "length":   udp.len,
            "payload_preview": _payload_preview(pkt),
        }

    # ── ICMP ─────────────────────────────────────────────────────────────
    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        base["protocol"] = "ICMP"
        base["details"] = {
            "type":    icmp.type,
            "code":    icmp.code,
            "type_name": _icmp_type_name(icmp.type, icmp.code),
            "id":      getattr(icmp, "id", None),
            "seq":     getattr(icmp, "seq", None),
        }

    else:
        # Other IP protocol (e.g. OSPF, GRE) – capture minimally
        base["protocol"] = f"IP/{ip.proto}"

    return base


# ── Helpers ───────────────────────────────────────────────────────────────────

def _decode_tcp_flags(flags) -> list[str]:
    flag_map = {
        "F": "FIN", "S": "SYN", "R": "RST",
        "P": "PSH", "A": "ACK", "U": "URG",
        "E": "ECE", "C": "CWR",
    }
    return [flag_map[f] for f in flag_map if f in str(flags)]


def _decode_field(val) -> str | None:
    if val is None:
        return None
    return val.decode(errors="replace") if isinstance(val, bytes) else str(val)


def _payload_preview(pkt, max_bytes: int = 32) -> str | None:
    if pkt.haslayer(Raw):
        raw = pkt[Raw].load
        return raw[:max_bytes].hex()
    return None


def _icmp_type_name(type_: int, code: int) -> str:
    names = {
        0:  "Echo Reply",
        3:  {0: "Net Unreachable", 1: "Host Unreachable", 3: "Port Unreachable"}.get(code, "Destination Unreachable"),
        5:  "Redirect",
        8:  "Echo Request",
        11: "Time Exceeded",
        30: "Traceroute",
    }
    return names.get(type_, f"Type {type_}")
