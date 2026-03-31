#!/bin/bash
# SSDP reflection — triggers ssdp_reflection detector
# Simulates SSDP responses (src_port=1900) directed at victim.
TARGET="${1:-172.28.0.20}"
COUNT="${2:-200}"
python3 -c "
from scapy.all import *
import sys

target = sys.argv[1]
count  = int(sys.argv[2])

# Simulate SSDP M-SEARCH responses: large UDP from port 1900
payload = b'HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n' + b'X' * 300

for i in range(count):
    pkt = IP(src='10.0.0.%d' % (i % 254 + 1), dst=target) / \
          UDP(sport=1900, dport=RandShort()) / \
          Raw(load=payload)
    send(pkt, verbose=False)
" "$TARGET" "$COUNT"
