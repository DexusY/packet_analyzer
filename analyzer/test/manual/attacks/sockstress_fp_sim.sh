#!/bin/bash
# sockstress false-positive: zero-window ACKs that exceed count threshold but
# fail the ratio check (legitimate receiver-side flow control).
#
# sockstress requires BOTH:
#   (1) zero_win_count >= threshold (20)
#   (2) zero_win_count / ack_count >= completion_ratio (0.8 = 80%)
#
# A receiver with genuine memory pressure may briefly advertise window=0 while
# still sending many normal ACKs, keeping the zero-window ratio well below 80%.
#
# Pattern:
#   25 zero-window ACKs (window=0) + 40 normal ACKs (window=8192).
#   Total ACKs = 65.  zero_win_count = 25 >= threshold(20) ← condition 1 met.
#   Ratio = 25/65 ≈ 0.38 < 0.80 ← condition 2 NOT met → NO ALERT expected.

TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"

python3 -c "
from scapy.all import *

target = '$TARGET'
port   = int('$PORT')
sport  = 45500

pkts = []
# 25 zero-window ACKs
for i in range(25):
    pkts.append(IP(dst=target)/TCP(sport=sport, dport=port, flags='A',
                                   window=0, seq=3000+i))
# 40 normal ACKs
for i in range(40):
    pkts.append(IP(dst=target)/TCP(sport=sport, dport=port, flags='A',
                                   window=8192, seq=3025+i))

send(pkts, verbose=False, inter=0)
"
