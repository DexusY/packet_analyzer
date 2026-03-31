#!/bin/bash
# NTP amplification — triggers ntp_amplification detector
# Simulates NTP monlist responses (src_port=123) with large payloads.
TARGET="${1:-172.28.0.20}"
COUNT="${2:-200}"
python3 -c "
from scapy.all import *
import sys

target = sys.argv[1]
count  = int(sys.argv[2])

# Simulate NTP monlist responses: large UDP from port 123
payload = b'\\x00' * 440

for i in range(count):
    pkt = IP(src='10.0.0.%d' % (i % 254 + 1), dst=target) / \
          UDP(sport=123, dport=RandShort()) / \
          Raw(load=payload)
    send(pkt, verbose=False)
" "$TARGET" "$COUNT"
