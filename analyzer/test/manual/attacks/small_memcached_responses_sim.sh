#!/bin/bash
# memcached_amplification false-positive: small memcached responses below payload threshold.
#
# memcached_amplification requires BOTH:
#   (1) src_port == 11211
#   (2) payload_len >= MA_MIN_PAYLOAD (100 bytes)
#
# A small memcached GET response (e.g. a short string value) produces a
# 50-byte UDP payload — below the 100-byte floor for amplification detection.
#
# Pattern:
#   100 UDP packets from src port 11211 with a 50-byte payload.
#   Count = 100 > threshold(50) ← count condition IS exceeded.
#   payload_len = 50 < MA_MIN_PAYLOAD(100) → packets not counted → NO ALERT.
#
# This specifically tests that the payload size guard prevents false alarms
# even when the response count exceeds the memcached threshold.

TARGET="${1:-172.28.0.20}"
COUNT="${2:-100}"

python3 -c "
from scapy.all import *

target = '$TARGET'
count  = int('$COUNT')
payload = b'\\x00' * 50   # 50 bytes — below MA_MIN_PAYLOAD(100)

pkts = [IP(src='10.4.%d.%d' % (i//254, i%254+1), dst=target) /
        UDP(sport=11211, dport=RandShort()) /
        Raw(load=payload)
        for i in range(count)]
send(pkts, verbose=False, inter=0)
"
