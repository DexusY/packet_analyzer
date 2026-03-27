#!/bin/bash
# FIN scan — triggers fin_scan detector (bare FIN to many unique dst ports)
TARGET="${1:-172.28.0.20}"
nmap -sF -p 1-100 --min-rate 500 -T4 "$TARGET"
