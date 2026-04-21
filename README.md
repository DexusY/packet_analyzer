# tcpwatch

A network IDS written in C99. Captures raw Ethernet frames from a NIC, parses them down to TCP/UDP, and runs each packet through detection modules looking for known attack patterns. Alerts go to a log file and optionally to MySQL.

Built as a learning project — no libpcap by default, all parsing is hand-written. Optional `--replay` mode uses libpcap to read `.pcap` files offline.

Requires `CAP_NET_RAW` (or root) on Linux.

---

## Quick start

```bash
# dependencies (Debian/Ubuntu)
sudo apt install gcc make libmysqlclient-dev docker.io docker-compose-plugin

cd analyzer
make

# start the database container
make db-start

# run on your default interface (eno1), with the DB and thresholds file
make run

# or with custom options
sudo ./tcpwatch -i wlan0 -c conf/thresholds.conf -w 8

# run as a daemon (writes PID to /var/run/tcpwatch.pid by default)
sudo ./tcpwatch -i eno1 -c conf/thresholds.conf -d

# hot-reload thresholds without restarting
kill -HUP $(cat /var/run/tcpwatch.pid)

# replay a captured pcap file (requires: make PCAP=1 && sudo apt install libpcap-dev)
sudo ./tcpwatch --replay capture.pcap -c conf/thresholds.conf
```

Stop with Ctrl+C or SIGTERM. It writes per-attacker profile files to `logs/ip/` before exiting.

---

## CLI

```
-i, --interface <name>     interface to capture on (default: eno1)
-c, --config <path>        threshold config file
-v, --verbose              print every packet, not just alerts
-q, --quiet                no stdout, log file only
-d, --daemon               daemonize (double-fork)
-w, --workers <n>          worker threads, 1-32 (default: 4)
    --pidfile <path>       PID file path (default: /var/run/tcpwatch.pid)
    --replay <file>        parse a .pcap file instead of live capture
    --no-db-config         ignore the attack_config table, use file/defaults only
```

Replay mode requires libpcap. Build with `make PCAP=1` (needs `libpcap-dev` installed).

Database connection is configured via environment variables:

```
TCPWATCH_DB_HOST   (default: db)
TCPWATCH_DB_PORT   (default: 3306)
TCPWATCH_DB_USER   (default: root)
TCPWATCH_DB_PASS   (default: rootpassword)
TCPWATCH_DB_NAME   (default: tcpwatch_db)
```

`make run` sets these to point at the local Docker container automatically.

---

## What it detects

**TCP (11 modules)**

| module | what |
|--------|------|
| `syn_flood` | SYN rate ≥ 200/s with low ACK/SYN ratio |
| `port_scan` | ≥ 20 unique ports probed via SYN in 5s |
| `fin_scan` | ≥ 20 unique ports with bare FIN in 5s |
| `xmas_scan` | FIN+PSH+URG scan |
| `ack_scan` | bare ACK scan |
| `synack_flood` | ≥ 200 SYN+ACKs to same victim in 1s |
| `ack_flood` | ≥ 200 bare ACKs to same endpoint in 1s |
| `rst_injection` | ≥ 5 RSTs on same connection in 3s |
| `fin_injection` | ≥ 5 FINs on same connection in 3s |
| `session_hijack` | TTL shift + SEQ/window anomalies (score-based) |
| `sockstress` | zero-window ACK exhaustion |

**UDP (6 modules)**

| module | what |
|--------|------|
| `udp_flood` | ≥ 500 packets to same endpoint in 1s |
| `udp_port_scan` | ≥ 20 unique ports in 5s |
| `dns_amplification` | DNS responses flooding a victim |
| `ntp_amplification` | NTP responses flooding a victim |
| `ssdp_reflection` | SSDP responses flooding a victim |
| `memcached_amplification` | memcached responses flooding a victim |

---

## Configuration

Thresholds use a three-layer priority chain:

```
1. compiled-in defaults   (baseline)
2. thresholds.conf        (applied if -c is given)
3. attack_config table    (wins if a DB row exists for the module)
```

On first run the DB table is empty, so only the .conf file applies. If you want to pin thresholds to the file even after populating the table, use `--no-db-config`.

Example conf section:

```ini
[syn_flood]
enabled=1
threshold=200
window_seconds=1
completion_ratio=0.2
ban_duration=300
```

To override from the DB:

```sql
SELECT id FROM attack_types WHERE name = 'syn_flood';

INSERT INTO attack_config
    (attack_type_id, is_enabled, threshold, window_seconds, completion_ratio, ban_duration_seconds)
VALUES (1, 1, 100, 1, 0.2, 300)
ON DUPLICATE KEY UPDATE threshold = VALUES(threshold);
```

---

## Output

**Log file** — `logs/<interface>.log`, one line per alert:

```
[2025-04-01 14:32:11] [ALERT] [HIGH] [syn_flood] 847 SYNs in 1s, ratio=0.02  src=192.168.1.45  dst=10.0.0.1:80
```

**Attacker profiles** — `logs/ip/<address>.profile`, written on clean shutdown. One file per attacking IP with OS guess (TTL-based), reverse DNS, targeted ports, attack timeline, and a rough assessment of the attack pattern.

Profiles are also flushed to the `attacker_profiles` table in MySQL on shutdown, with rDNS and packet counts filled in.

---

## Database schema

Six tables in `database/init.sql`:

- `attack_types` — module name registry, seeded by the sensor on connect
- `attack_config` — per-module threshold overrides (config layer 3)
- `attacker_profiles` — one row per (src_ip, attack_type), with OS guess, IP class, rDNS, alert/packet counts
- `attack_events` — individual alerts with timestamp, level, description
- `sensor_sessions` — start/stop records with frame and drop counters
- `ban_list` — prepared for a future response layer

The sensor runs natively; only the database runs in Docker. `AF_PACKET` raw sockets are network-namespace-scoped, so the sensor has to be on the host to see real traffic.

---

## Architecture notes

The capture thread pushes raw frames into a 1024-slot ring buffer and never blocks — if the buffer is full the frame is dropped and counted. A pool of worker threads reads from the ring, parses (stateless, no lock), then acquires a single lock to run the detectors and update the attacker profiler. DB writes are async: `db_log_alert()` just enqueues to a second ring and returns; a dedicated writer thread handles the MySQL I/O. If the DB is down the sensor keeps running with file-only logging.

Each detector is an independent module in `modules/<name>/` with its own hash table. Once a detector fires within a window, it suppresses further alerts for that connection until the window resets — so you get one alert per event, not a flood of them. Adding a new detector means creating the directory and adding one line to `register_detectors()` in `main.c`.

SIGHUP triggers a live reload: the config file is re-parsed and all detector thresholds are updated without dropping any connections. The main loop wraps `capture_loop()` so that when EINTR wakes it, it returns to the caller, reloads, and re-enters capture — no restart needed.

A `tcpwatch.service` systemd unit is included in `analyzer/`. It sets `AmbientCapabilities=CAP_NET_RAW` so the daemon doesn't need to run as root, and wires `ExecReload` to `kill -HUP` so `systemctl reload tcpwatch` triggers the hot-reload path.

---

## Testing

Integration tests in `analyzer/test/automated/` run tcpwatch against two Docker containers (a Kali-based attacker and a target).

```bash
pip install pytest
cd analyzer/test/automated
sudo pytest -v
```

`test_false_positives.py` is the one I spent the most time on — legitimate traffic patterns (slow-start, CDN TTL jitter, TCP retransmits, FIN+ACK teardowns) that were triggering false alarms before the thresholds and guards were tuned.

---

## What's missing / TODO

- IPv6 (parser drops non-IPv4 at the Ethernet stage)
- Response layer — the `ban_list` table is there but nothing enforces it yet
