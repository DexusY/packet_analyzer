#!/bin/bash
# Simulates TCP slow-start window growth on a steady connection.
#
# Pattern:
#   All packets on the same 4-tuple, TTL constant.
#   Window starts at 5840 and doubles each step: 5840 → 11680 → 23360 → 46720 → 65535.
#   Final window is ~11x the baseline — well above WIN_SHIFT_RATIO(4) if growth
#   were flagged.  With the fix (only shrinkage is suspicious) the score stays 0.
#
# Expected session_hijack score:
#   TTL anomaly:   0   (TTL never changes)
#   Window shift:  0   (window only grows — shrinkage check never fires)
#   SEQ anomaly:   0   (SEQ advances monotonically)
#   Total: 0  <  threshold(8)  →  NO ALERT

TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"

python3 -c "
from scapy.all import *
import time

target = '$TARGET'
port   = int('$PORT')
sport  = 45100

seq = 2000

# Baseline packet
pkt = IP(dst=target, ttl=64)/TCP(sport=sport, dport=port,
         flags='A', window=5840, seq=seq, ack=1)
send(pkt, verbose=False)
seq += 1
time.sleep(0.02)

# Window doubles each step (TCP slow-start / congestion window growth)
for win in [11680, 23360, 46720, 65535, 65535, 65535]:
    pkt = IP(dst=target, ttl=64)/TCP(sport=sport, dport=port,
             flags='A', window=win, seq=seq, ack=1)
    send(pkt, verbose=False)
    seq += 1
    time.sleep(0.02)
"
