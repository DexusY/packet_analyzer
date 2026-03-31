#!/bin/bash
# UDP flood — triggers udp_flood detector (high volume UDP to single endpoint)
TARGET="${1:-172.28.0.20}"
PORT="${2:-80}"
hping3 --udp --flood -p "$PORT" "$TARGET" &
HPING_PID=$!
sleep "${3:-5}"
kill "$HPING_PID" 2>/dev/null
wait "$HPING_PID" 2>/dev/null
