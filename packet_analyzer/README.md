# Network Packet Analyzer

A Python-based network packet sniffer, parser, and security monitor built with Scapy.

## Features

| Feature | Details |
|---|---|
| **Protocols parsed** | TCP, UDP, ICMP, HTTP (request + response) |
| **Live dashboard** | Terminal UI refreshes every second |
| **Security detection** | Port scan, SYN flood, ICMP flood, large payload |
| **Logging** | All packets → `logs/traffic_<session>.jsonl` |
| **Offline analysis** | `analyze_logs.py` for post-capture reporting |

## Project Structure

```
packet_analyzer/
├── sniffer.py        # Main entry point + live dashboard
├── parser.py         # Packet → dict parsing layer
├── logger.py         # Anomaly detection + JSONL logging
├── analyze_logs.py   # Offline log analysis utility
├── requirements.txt
└── logs/             # Auto-created on first run
    ├── traffic_<ts>.jsonl
    └── alerts_<ts>.log
```

## Quick Start

### Install dependencies
```bash
pip install -r requirements.txt
```

### Run live capture (requires root)
```bash
sudo python sniffer.py                   # all interfaces
sudo python sniffer.py -i eth0           # specific interface
sudo python sniffer.py -f "tcp port 80"  # BPF filter
sudo python sniffer.py --count 500       # stop after 500 packets
```

### Run demo (no root needed)
```bash
python sniffer.py --demo
```
Replays synthetic packets including a simulated port scan so you can see the dashboard and alerts without live traffic.

### Analyze saved logs
```bash
python analyze_logs.py                         # auto-picks latest log
python analyze_logs.py logs/traffic_XYZ.jsonl  # specific log file
```

## Security Detections

| Alert | Trigger |
|---|---|
| Port Scan | Same source hits ≥ 15 unique TCP ports within 10 s |
| SYN Flood | Same source sends ≥ 50 SYN packets within 5 s |
| ICMP Flood | Same source sends ≥ 30 ICMP packets within 10 s |
| Large Payload | Single packet > 5,000 bytes |

Thresholds are configurable at the top of `logger.py`.

## Log Format (JSONL)

Each line is a JSON object:
```json
{
  "timestamp": "2025-06-26 14:32:01.123",
  "src_ip": "192.168.1.10",
  "dst_ip": "93.184.216.34",
  "ttl": 64,
  "length": 60,
  "protocol": "TCP",
  "details": {
    "src_port": 54321,
    "dst_port": 80,
    "flags": ["SYN"],
    "window": 65535,
    "seq": 12345678,
    "ack": 0
  }
}
```

## Extending the Project

- **Add DNS parsing**: Hook `scapy.layers.dns.DNS` in `parser.py`
- **Add GeoIP lookup**: Use `geoip2` library to enrich `src_ip` with country/ASN
- **Export to PCAP**: Use `scapy.utils.wrpcap()` to save packets for Wireshark
- **Web dashboard**: Replace the terminal UI with a Flask + WebSocket server
- **ML anomaly detection**: Feed the JSONL logs into scikit-learn for baseline modeling
