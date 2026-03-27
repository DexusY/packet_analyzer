#!/bin/bash
# Session hijack — triggers session_hijack detector (TTL + window + SEQ anomalies)
# Sends packets to same flow with varying TTL and window sizes to simulate hijack
TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"
python3 -c "
from scapy.all import *
# First establish a 'normal' baseline with consistent TTL/window
for i in range(5):
    pkt = IP(dst='$TARGET', ttl=64)/TCP(sport=54321, dport=$PORT, flags='A', window=65535, seq=1000+i)
    send(pkt, verbose=False)

# Now send anomalous packets: different TTL, window, and big SEQ jumps
for i in range(15):
    pkt = IP(dst='$TARGET', ttl=128)/TCP(sport=54321, dport=$PORT, flags='A', window=1024, seq=999999+i*1000)
    send(pkt, verbose=False)
"
