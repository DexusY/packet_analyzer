#!/bin/bash
# FIN injection — triggers fin_injection detector (repeated FIN to same flow)
# Uses scapy to send FIN+ACK packets to a specific connection
TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"
COUNT="${3:-20}"
python3 -c "
from scapy.all import *
for i in range($COUNT):
    pkt = IP(dst='$TARGET')/TCP(sport=12345, dport=$PORT, flags='FA', seq=1000+i)
    send(pkt, verbose=False)
"
