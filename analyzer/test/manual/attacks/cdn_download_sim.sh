#!/bin/bash
# Simulates a CDN-served large-file download (e.g. apt install from Ubuntu servers).
#
# Pattern:
#   Phase 1 — 5 packets establishing baseline: TTL=56, window=8760
#   Phase 2 — CDN edge node changes: TTL shifts to 50 (6-hop delta, within the
#              TTL_SHIFT_MAX=10 limit), window GROWS via TCP slow-start
#   Phase 3 — one normal retransmit (SEQ goes backward by 3 steps)
#   Phase 4 — stream resumes normally
#
# Expected session_hijack score:
#   TTL anomaly:    |50-56| = 6  ≤ TTL_SHIFT_MAX(10)  → 0 pts
#   Window shift:   only grows, never shrinks below base/4  → 0 pts
#   Retransmit:     1 backward SEQ                          → 4 pts
#   Total: 4  <  threshold(8)  →  NO ALERT

TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"

python3 -c "
from scapy.all import *
import time

target = '$TARGET'
port   = int('$PORT')
sport  = 45000

# Phase 1: baseline
for i in range(5):
    pkt = IP(dst=target, ttl=56)/TCP(sport=sport, dport=port,
             flags='A', window=8760, seq=1000+i, ack=1)
    send(pkt, verbose=False)
    time.sleep(0.02)

# Phase 2: TTL shifts by 6 hops, window grows (slow-start)
slow_start_windows = [17520, 35040, 52560, 65535]
for i, win in enumerate(slow_start_windows):
    pkt = IP(dst=target, ttl=50)/TCP(sport=sport, dport=port,
             flags='A', window=win, seq=1005+i, ack=1)
    send(pkt, verbose=False)
    time.sleep(0.02)

# Phase 3: one retransmit (seq=1002 is behind seq_high of 1008)
pkt = IP(dst=target, ttl=50)/TCP(sport=sport, dport=port,
         flags='A', window=65535, seq=1002, ack=1)
send(pkt, verbose=False)
time.sleep(0.02)

# Phase 4: resume normally
for i in range(4):
    pkt = IP(dst=target, ttl=50)/TCP(sport=sport, dport=port,
             flags='A', window=65535, seq=1009+i, ack=1)
    send(pkt, verbose=False)
    time.sleep(0.02)
"
