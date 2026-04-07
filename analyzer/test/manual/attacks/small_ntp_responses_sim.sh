#!/bin/bash
# ntp_amplification false-positive: standard-size NTP responses below payload threshold.
#
# ntp_amplification requires BOTH:
#   (1) src_port == 123
#   (2) payload_len >= NA_MIN_PAYLOAD (100 bytes)
#
# A normal NTP server response (mode 4, stratum 2) is 48 bytes — this is the
# standard NTPv3/v4 packet size and represents legitimate time-sync traffic.
#
# Pattern:
#   200 UDP packets from src port 123 with a 48-byte payload.
#   payload_len = 48 < NA_MIN_PAYLOAD(100) → packets not counted → NO ALERT.

TARGET="${1:-172.28.0.20}"
COUNT="${2:-200}"

python3 -c "
from scapy.all import *

target = '$TARGET'
count  = int('$COUNT')
payload = b'\\x00' * 48   # 48 bytes — standard NTP response size

pkts = [IP(src='10.2.%d.%d' % (i//254, i%254+1), dst=target) /
        UDP(sport=123, dport=RandShort()) /
        Raw(load=payload)
        for i in range(count)]
send(pkts, verbose=False, inter=0)
"
