#!/bin/bash
#
# Build and start attacker + target containers in separate Konsole tabs.
# Usage: ./test/manual/start_containers.sh
#

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DOCKER_DIR="$SCRIPT_DIR/../docker"
COMPOSE_FILE="$DOCKER_DIR/docker-compose.yml"

echo "[*] Building containers..."
docker compose -f "$COMPOSE_FILE" build

echo "[*] Starting containers..."
docker compose -f "$COMPOSE_FILE" up -d

# Wait for both containers to be running
for container in tcpwatch_attacker tcpwatch_target; do
    for i in $(seq 1 10); do
        state=$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null || echo "false")
        if [ "$state" = "true" ]; then
            echo "[+] $container is running"
            break
        fi
        sleep 1
    done
done

echo "[*] Opening shells in Konsole..."

konsole --new-tab -e bash -c "
    echo '=== ATTACKER (172.28.0.10) ==='
    docker exec -it tcpwatch_attacker bash
" &

konsole --new-tab -e bash -c "
    echo '=== TARGET (172.28.0.20) ==='
    docker exec -it tcpwatch_target bash
" &

echo "[+] Done. Two Konsole tabs opened with attacker and target shells."
echo "[*] To stop: docker compose -f $COMPOSE_FILE down -v"
