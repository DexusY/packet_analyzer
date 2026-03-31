#!/bin/bash
# DNS amplification — triggers dns_amplification detector
# Simulates DNS responses (src_port=53) with large payloads directed at victim.
TARGET="${1:-172.28.0.20}"
COUNT="${2:-200}"
python3 -c "
from scapy.all import *
import sys

target = sys.argv[1]
count  = int(sys.argv[2])

# Simulate DNS amplification responses: large UDP from port 53
# The payload simulates a large DNS response (512+ bytes)
payload = b'\\x00' * 512

for i in range(count):
    pkt = IP(src='10.0.0.%d' % (i % 254 + 1), dst=target) / \
          UDP(sport=53, dport=RandShort()) / \
          Raw(load=payload)
    send(pkt, verbose=False)
" "$TARGET" "$COUNT"
