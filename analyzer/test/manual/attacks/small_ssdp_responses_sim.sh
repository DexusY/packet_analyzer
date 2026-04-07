#!/bin/bash
# ssdp_reflection false-positive: compact SSDP responses below payload threshold.
#
# ssdp_reflection requires BOTH:
#   (1) src_port == 1900
#   (2) payload_len >= SR_MIN_PAYLOAD (100 bytes)
#
# A minimal UPnP/SSDP 200 OK response with a short location URL can fit in
# ~80 bytes — below the 100-byte floor used to filter non-amplified replies.
#
# Pattern:
#   200 UDP packets from src port 1900 with an 80-byte payload.
#   payload_len = 80 < SR_MIN_PAYLOAD(100) → packets not counted → NO ALERT.

TARGET="${1:-172.28.0.20}"
COUNT="${2:-200}"

python3 -c "
from scapy.all import *

target = '$TARGET'
count  = int('$COUNT')
payload = b'\\x00' * 80   # 80 bytes — below SR_MIN_PAYLOAD(100)

pkts = [IP(src='10.3.%d.%d' % (i//254, i%254+1), dst=target) /
        UDP(sport=1900, dport=RandShort()) /
        Raw(load=payload)
        for i in range(count)]
send(pkts, verbose=False, inter=0)
"
