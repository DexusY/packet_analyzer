#!/bin/bash
# ACK scan — triggers ack_scan detector (bare ACK to many unique dst ports)
TARGET="${1:-172.28.0.20}"
nmap -sA -p 1-100 --min-rate 500 -T4 "$TARGET"
