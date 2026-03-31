#!/bin/bash
# UDP port scan — triggers udp_port_scan detector (many unique dst ports)
TARGET="${1:-172.28.0.20}"
nmap -sU --top-ports 100 -T4 --max-retries 0 "$TARGET"
