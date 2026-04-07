#!/bin/bash
# fin_injection false-positive: FIN count below threshold on the same flow.
#
# fin_injection threshold = 5 FINs in 3 s window.
# fin_injection uses a bitmask check (flags & TCP_FIN), so FIN+ACK also counts.
# A legitimate graceful shutdown rarely sends more than 1-2 FINs on a flow.
#
# Pattern:
#   4 FIN+ACK packets to the same src→dst:port 4-tuple.
#   Count = 4 < threshold(5) → NO ALERT expected.

TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"

python3 -c "
from scapy.all import *

target = '$TARGET'
port   = int('$PORT')

pkts = [IP(dst=target)/TCP(sport=44000, dport=port, flags='FA', seq=2000+i)
        for i in range(4)]
send(pkts, verbose=False)
"
