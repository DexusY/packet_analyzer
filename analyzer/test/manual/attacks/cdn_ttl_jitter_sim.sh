#!/bin/bash
# Simulates TTL jitter from CDN/anycast routing on an otherwise clean connection.
#
# Pattern:
#   Packets on the same 4-tuple, TTL oscillates: starts at 60, then drops to
#   52 (8-hop delta) and 54 (6-hop delta) — within TTL_SHIFT_MAX=10.
#   Window and SEQ are steady (no other anomalies).
#
# Expected session_hijack score:
#   TTL anomaly:   max delta = 8  ≤  TTL_SHIFT_MAX(10)  → 0 pts
#   Window shift:  0   (window constant)
#   SEQ anomaly:   0   (SEQ advances monotonically)
#   Total: 0  <  threshold(8)  →  NO ALERT

TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"

python3 -c "
from scapy.all import *
import time

target = '$TARGET'
port   = int('$PORT')
sport  = 45200

# (ttl, seq_offset) pairs — TTL varies within the allowed 10-hop range
packets = [
    (60, 0),
    (60, 1),
    (52, 2),   # delta = 8 from baseline 60 — within limit
    (54, 3),   # delta = 6
    (60, 4),
    (52, 5),
    (60, 6),
    (54, 7),
    (60, 8),
]

for ttl, i in packets:
    pkt = IP(dst=target, ttl=ttl)/TCP(sport=sport, dport=port,
             flags='A', window=65535, seq=3000+i, ack=1)
    send(pkt, verbose=False)
    time.sleep(0.02)
"
