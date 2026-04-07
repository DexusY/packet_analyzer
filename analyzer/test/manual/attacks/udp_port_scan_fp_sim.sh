#!/bin/bash
# udp_port_scan false-positive: UDP probes to fewer unique ports than threshold.
#
# udp_port_scan threshold = 20 unique dst_ports in 5 s.
# Legitimate service discovery (e.g. checking 15 known UDP services) stays
# well under this limit.
#
# Pattern:
#   UDP packets to 15 unique destination ports from the attacker IP.
#   unique_ports = 15 < threshold(20) → NO ALERT expected.

TARGET="${1:-172.28.0.20}"

python3 -c "
from scapy.all import *

target = '$TARGET'
sport  = 51000

# 15 unique destination ports — a legitimate service probe range
ports = [53, 67, 69, 111, 123, 137, 161, 162, 500, 514, 520, 1194, 1900, 4500, 5353]

pkts = [IP(dst=target)/UDP(sport=sport, dport=p)/Raw(load=b'probe')
        for p in ports]
send(pkts, verbose=False)
"
