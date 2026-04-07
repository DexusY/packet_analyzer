#!/bin/bash
# SYN flood false-positive: high SYN volume but interleaved ACKs keep ratio >= 0.2.
#
# Pattern:
#   334 packets: every 4th is a pure ACK, the rest are SYNs.
#   Resulting counts: ~250 SYN + ~84 ACK → ACK/SYN ratio ≈ 0.34.
#
# syn_flood requires BOTH:
#   (1) syn_count >= threshold (200)
#   (2) ack_count / syn_count < completion_ratio (0.2)
#
# With ratio 0.34 ≥ 0.2, condition (2) is FALSE → NO ALERT expected.

TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"

python3 -c "
from scapy.all import *

target = '$TARGET'
port   = int('$PORT')
sport  = 41000

pkts = []
for i in range(334):
    if i % 4 == 3:
        pkts.append(IP(dst=target)/TCP(sport=sport, dport=port, flags='A', seq=i))
    else:
        pkts.append(IP(dst=target)/TCP(sport=sport, dport=port, flags='S', seq=i))

send(pkts, verbose=False, inter=0)
"
