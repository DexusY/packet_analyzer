#!/bin/bash
# fin_scan false-positive: normal TCP graceful teardown (FIN+ACK) to many ports.
#
# fin_scan uses an EXACT flag match: flags == TCP_FIN (0x01).
# A FIN+ACK packet has flags = 0x11, which does NOT match 0x01.
#
# Pattern:
#   FIN+ACK (flags='FA') sent to 25 different destination ports.
#   This simulates a host closing many legitimate connections gracefully.
#
# Expected:
#   fin_scan threshold (20 unique bare-FIN ports) is irrelevant — these packets
#   never enter the fin_scan counter at all. → NO ALERT expected.

TARGET="${1:-172.28.0.20}"

python3 -c "
from scapy.all import *

target = '$TARGET'
sport  = 42000

pkts = []
for port in range(1024, 1049):   # 25 unique destination ports
    pkts.append(IP(dst=target)/TCP(sport=sport, dport=port, flags='FA', seq=1000))

send(pkts, verbose=False, inter=0)
"
