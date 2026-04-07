#!/bin/bash
# rst_injection false-positive: RST count below threshold on the same flow.
#
# rst_injection threshold = 5 RSTs in 3 s window.
# A single TCP connection closure, OS RST on port-unreachable, or a brief
# network hiccup legitimately produces 1-4 RST packets on a flow.
#
# Pattern:
#   4 RST packets to the same src→dst:port 4-tuple.
#   Count = 4 < threshold(5) → NO ALERT expected.

TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"

python3 -c "
from scapy.all import *

target = '$TARGET'
port   = int('$PORT')

pkts = [IP(dst=target)/TCP(sport=43000, dport=port, flags='R', seq=1000+i)
        for i in range(4)]
send(pkts, verbose=False)
"
