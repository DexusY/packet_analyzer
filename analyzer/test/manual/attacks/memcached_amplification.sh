#!/bin/bash
# Memcached amplification — triggers memcached_amplification detector
# Simulates memcached responses (src_port=11211) directed at victim.
TARGET="${1:-172.28.0.20}"
COUNT="${2:-100}"
python3 -c "
from scapy.all import *
import sys

target = sys.argv[1]
count  = int(sys.argv[2])

# Simulate memcached stats responses: large UDP from port 11211
payload = b'STAT ' + b'A' * 1400

for i in range(count):
    pkt = IP(src='10.0.0.%d' % (i % 254 + 1), dst=target) / \
          UDP(sport=11211, dport=RandShort()) / \
          Raw(load=payload)
    send(pkt, verbose=False)
" "$TARGET" "$COUNT"
