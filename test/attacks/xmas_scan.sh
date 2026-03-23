#!/bin/bash
# XMAS scan — triggers xmas_scan detector (FIN+PSH+URG to many unique dst ports)
TARGET="${1:-172.28.0.20}"
nmap -sX -p 1-100 --min-rate 500 -T4 "$TARGET"
