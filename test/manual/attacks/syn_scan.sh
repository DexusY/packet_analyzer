#!/bin/bash
# SYN scan — triggers port_scan detector (many unique dst ports with SYN)
TARGET="${1:-172.28.0.20}"
nmap -sS -p 1-100 --min-rate 500 -T4 "$TARGET"
