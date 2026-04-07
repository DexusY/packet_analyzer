#!/bin/bash
# udp_flood false-positive: high UDP volume that stays just below threshold.
#
# udp_flood threshold = 500 packets to the same dst_ip:dst_port in 1 s.
#
# Pattern:
#   490 UDP packets to the same endpoint.
#   Count = 490 < threshold(500) → NO ALERT expected.

TARGET="${1:-172.28.0.20}"
PORT="${2:-53}"

python3 -c "
from scapy.all import *

target = '$TARGET'
port   = int('$PORT')

pkts = [IP(dst=target)/UDP(sport=50000+i, dport=port)/Raw(load=b'x'*20)
        for i in range(490)]
send(pkts, verbose=False, inter=0)
"
