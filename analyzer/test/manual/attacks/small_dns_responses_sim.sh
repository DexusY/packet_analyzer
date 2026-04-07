#!/bin/bash
# dns_amplification false-positive: small DNS responses below payload threshold.
#
# dns_amplification requires BOTH:
#   (1) src_port == 53
#   (2) payload_len >= DA_MIN_PAYLOAD (64 bytes)
#
# Normal DNS responses to simple A/AAAA queries are 30-60 bytes — well under
# the 64-byte floor used to filter out non-amplified replies.
#
# Pattern:
#   200 UDP packets from src port 53 with a 30-byte payload.
#   payload_len = 30 < DA_MIN_PAYLOAD(64) → packets not counted → NO ALERT.
#
# Note: even if count were high, the payload check gates entry into the counter,
# so no dns_amplification alert can fire regardless of count.

TARGET="${1:-172.28.0.20}"
COUNT="${2:-200}"

python3 -c "
from scapy.all import *
import sys

target = '$TARGET'
count  = int('$COUNT')
payload = b'\\x00' * 30   # 30 bytes — below DA_MIN_PAYLOAD(64)

pkts = [IP(src='10.1.%d.%d' % (i//254, i%254+1), dst=target) /
        UDP(sport=53, dport=RandShort()) /
        Raw(load=payload)
        for i in range(count)]
send(pkts, verbose=False, inter=0)
"
