<p align="center">
  <strong>tcpwatch</strong><br>
  <em>Real-time network intrusion detection system written in C99</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/language-C99-blue?style=flat-square" alt="C99">
  <img src="https://img.shields.io/badge/platform-Linux-lightgrey?style=flat-square" alt="Linux">
  <img src="https://img.shields.io/badge/TCP_detectors-11-orange?style=flat-square" alt="11 TCP detectors">
  <img src="https://img.shields.io/badge/UDP_detectors-6-orange?style=flat-square" alt="6 UDP detectors">
  <img src="https://img.shields.io/badge/dependencies-none-green?style=flat-square" alt="no deps">
</p>

---

## Table of contents

- [What is tcpwatch](#what-is-tcpwatch)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Detection threshold configuration](#detection-threshold-configuration)
- [Database](#database)
- [Frame parsing: Ethernet → IP → TCP/UDP](#frame-parsing-ethernet--ip--tcpudp)
- [Support modules](#support-modules)
- [TCP detection modules](#tcp-detection-modules)
- [UDP detection modules](#udp-detection-modules)
- [Directory structure](#directory-structure)
- [Logs and attacker profiles](#logs-and-attacker-profiles)
- [Testing](#testing)
- [Future improvements](#future-improvements)

---

## What is tcpwatch

`tcpwatch` is a terminal-based IDS (Intrusion Detection System).
It captures raw Ethernet frames directly from a network interface, parses them
down to the TCP and UDP layers, and runs every packet through **17 detection
modules** (11 TCP, 6 UDP) that identify known attack patterns.

All protocol parsing (Ethernet, IPv4, TCP, UDP) is written from scratch — no
external libraries are used for packet handling.

The capture and processing pipeline is **multithreaded**: one dedicated producer
thread reads frames from the NIC and places them into a lock-free ring buffer,
while a configurable pool of worker threads parses and analyses them in parallel.
Alert events are persisted to a MySQL database for later querying and dashboarding.

---

## Architecture

### System overview

```
┌─────────────────────────────────────────────────────────┐
│                     Host machine                        │
│                                                         │
│  ┌──────────────────────────────────────────────────┐   │
│  │           tcpwatch  (native binary)              │   │
│  │                                                  │   │
│  │   AF_PACKET raw socket (promiscuous mode)        │   │
│  │          ↓                                       │   │
│  │   ring buffer  →  worker threads                 │   │
│  │          ↓              ↓                        │   │
│  │   parser  ──→  11 TCP detectors                  │   │
│  │                6  UDP detectors                  │   │
│  │                attacker profiler                 │   │
│  │          ↓                                       │   │
│  │   logs/  (file)    ──→   MySQL  ──────────────┐  │   │
│  └──────────────────────────────────────────────-─┘  │   │
│                                                  │    │   │
│  ┌───────────────────────────────────────────────┘    │   │
│  │           Docker                                   │   │
│  │   ┌─────────────────────┐                          │   │
│  │   │  mysql:8.0          │                          │   │
│  │   │  port 127.0.0.1:    │                          │   │
│  │   │       3306:3306     │ ◄────────────────────────┘   │
│  │   │  volume: mysql_data │                              │
│  │   └─────────────────────┘                              │
│  └─────────────────────────────────────────────────────   │
└─────────────────────────────────────────────────────────┘
```

### Why tcpwatch runs natively on the host

tcpwatch opens an `AF_PACKET` raw socket in promiscuous mode to capture every
Ethernet frame that passes through the NIC:

```c
socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
```

`AF_PACKET` is scoped to the **network namespace** of the process. A Docker
container runs in its own isolated network namespace, so a containerised sensor
would only see traffic on the container's virtual `eth0`, not the real physical
interface. Running the sensor natively is the only way to observe actual host
traffic.

The sensor therefore runs as a compiled binary directly on the host machine and
requires `CAP_NET_RAW` (or root) to open the raw socket.

### Why the database runs in Docker

MySQL has no such requirement — it simply listens on a TCP port. Docker is a
clean way to run it without installing MySQL system-wide. The container port is
bound to `127.0.0.1:3306` only, so it is not reachable from the network.

The sensor connects with `libmysqlclient` using credentials passed via
environment variables. If the database is unavailable, the sensor degrades
gracefully and continues writing to flat log files only.

### Internal pipeline

```
main()
  ├── parse_args()              CLI flags: -i, -c, -v, -w, -d
  ├── install_signal_handlers() SIGINT/SIGTERM → g_running = 0
  ├── log_open()                open logs/<interface>.log
  ├── config_load()             load thresholds from .conf file (optional)
  ├── db_init()                 connect to MySQL (non-fatal if unreachable)
  ├── ap_init()                 initialize attacker profiler
  ├── register_detectors()      register all 17 detection modules
  │     └── make_config()       for each module, apply three-layer config:
  │           1. compiled-in defaults
  │           2. .conf file values    (config_get — if -c was given)
  │           3. attack_config table  (db_load_config — if DB row exists)
  ├── ring_init()               allocate ring buffer (1024 × 64 KB slots)
  ├── worker_pool_start()       spawn N worker threads
  ├── capture_init()            open AF_PACKET raw socket, enable promisc
  │
  ├── capture_loop()  ◄──────── PRODUCER (main thread)
  │       │
  │       │   recvfrom() → raw Ethernet frame
  │       └── ring_push()       copy into ring buffer (drop if full)
  │
  │                    RING BUFFER (mutex + condvar)
  │                             │
  │              ┌──────────────┼──────────────┐
  │           Worker 1       Worker 2       Worker N   (CONSUMERS)
  │              │
  │              ├── ring_pop()             block until frame available
  │              ├── parser_parse()         Ethernet→IP→TCP  (stateless, no lock)
  │              ├── parser_parse_udp()     Ethernet→IP→UDP  (stateless, no lock)
  │              └── [process_lock]
  │                    ├── ap_feed_packet() update attacker profile
  │                    ├── detector.feed()  run each TCP detector
  │                    ├── udp_detector.feed() run each UDP detector
  │                    │     └── alert? → log file + db_log_alert() (enqueue, non-blocking)
  │                    └── tick()           expire stale hash entries (1s)
  │
  ├── capture_destroy()         close socket, disable promisc
  ├── ring_shutdown() + worker_pool_stop()
  ├── ap_dump_all()             write logs/ip/*.profile
  ├── db_session_stop()         record session end in MySQL
  └── exit
```

### Key design principles

- **Producer never blocks.** If the ring buffer is full a frame is dropped and a
  counter is incremented. The capture thread stays at wire speed.
- **Parsing is parallel.** `parser_parse()` / `parser_parse_udp()` are stateless;
  all workers parse frames concurrently.
- **Detection is serialized.** Detectors share static hash tables so a single
  `process_lock` serializes `feed()` and `tick()` calls. Throughput gains come
  from decoupling capture from processing and from parallel parsing.
- **`main.c` knows nothing about specific attacks.** It only iterates over a
  `detector_t[]` array. Adding a new attack type = new directory in `modules/` +
  one registration line.
- **Database is best-effort and non-blocking.** If `db_init()` fails, the sensor
  logs to files and continues. `db_log_alert()` enqueues to a ring buffer and
  returns immediately — a dedicated writer thread handles the MySQL writes so a
  slow or timing-out database never delays detection or capture.

---

## Quick start

### Prerequisites

```bash
# Debian / Ubuntu
sudo apt install gcc make libmysqlclient-dev docker.io docker-compose-plugin
```

### Build

```bash
cd analyzer
make
```

### Start the database container

```bash
# From the analyzer directory
make db-start       # starts MySQL container, waits until healthy

# Or directly from the repo root
docker compose up -d --wait db
```

### Run tcpwatch

```bash
# Build, start DB if needed, then run (default interface: eno1)
make run

# Override the interface
make run IFACE=wlan0

# Or manually with custom options
sudo ./tcpwatch -i eno1 -c conf/thresholds.conf -w 8
```

### Stop

```bash
# Stop tcpwatch: Ctrl+C  (writes attacker profiles before exiting)

# Stop the database container (data volume is preserved)
make db-stop
```

### CLI options

| Flag | Description | Default |
|------|-------------|---------|
| `-i`, `--interface <name>` | Network interface to capture on | `eno1` |
| `-c`, `--config <path>` | Path to threshold config file | none |
| `-v`, `--verbose` | Print every packet, not only alerts | off |
| `-q`, `--quiet` | Suppress stdout, write to log file only | off |
| `-d`, `--daemon` | Daemonize (double-fork, stdin/out/err → /dev/null) | off |
| `-w`, `--workers <n>` | Worker thread count (1–32) | 4 |
| `-h`, `--help` | Show help | |

### Database connection (environment variables)

| Variable | Default | Description |
|----------|---------|-------------|
| `TCPWATCH_DB_HOST` | `db` | MySQL host |
| `TCPWATCH_DB_PORT` | `3306` | MySQL port |
| `TCPWATCH_DB_USER` | `root` | MySQL user |
| `TCPWATCH_DB_PASS` | `rootpassword` | MySQL password |
| `TCPWATCH_DB_NAME` | `tcpwatch_db` | Database name |

`make run` sets these automatically to point at the local container
(`127.0.0.1:3306`).

---

## Detection threshold configuration

Every detector is configured through a **three-layer priority chain**.
Each layer overrides only the values it provides; everything else falls
through to the layer below:

```
priority (highest → lowest)
──────────────────────────────────────────────────────
3. database  attack_config table   ← wins if a row exists for the module
2. .conf file                      ← applied if -c flag was given
1. compiled-in defaults            ← always the baseline
──────────────────────────────────────────────────────
```

On the **first run**, before the `attack_config` table has any rows, the
`.conf` file drives all thresholds exactly as before. As you insert rows
into `attack_config` (manually or via a future API), those values take over
for the affected modules without touching the file.

### .conf file

The default file lives at `conf/thresholds.conf` and is the recommended
starting point for tuning before a management API is available.

```ini
# Comments start with #
[syn_flood]
enabled=1
threshold=200
window_seconds=1
completion_ratio=0.2
ban_duration=300
```

Missing keys keep their compiled-in defaults. You can override only the
modules you want to tune.

### Overriding via the database

Insert a row into `attack_config` to make the DB the authoritative source
for that module. The sensor reads this table at startup — no restart or file
edit needed once the row is there.

```sql
-- look up the module id
SELECT id FROM attack_types WHERE name = 'syn_flood';  -- e.g. 1

-- insert or update thresholds for syn_flood
INSERT INTO attack_config
    (attack_type_id, is_enabled, threshold, window_seconds,
     completion_ratio, ban_duration_seconds)
VALUES (1, 1, 100, 1, 0.2000, 300)
ON DUPLICATE KEY UPDATE
    threshold      = VALUES(threshold),
    window_seconds = VALUES(window_seconds);
```

At startup tcpwatch prints which source each module used:

```
[config] syn_flood                loaded from database
[config] port_scan                using file/default (no DB row)
```

### Parameters

| Parameter | Type | Meaning |
|-----------|------|---------|
| `enabled` | 0/1 | Enable or disable this module |
| `threshold` | uint | Trigger level — packet count, unique ports, or suspicion score depending on module |
| `window_seconds` | uint | Rolling detection window |
| `completion_ratio` | float | Used by `syn_flood` (min ACK/SYN ratio) and `sockstress` (zero-window ACK ratio) |
| `ban_duration` | uint | Future ban expiry in seconds |

### Default threshold values

| Module | threshold | window_seconds | completion_ratio |
|--------|-----------|----------------|-----------------|
| `syn_flood` | 200 | 1 | 0.2 |
| `port_scan` | 20 | 5 | — |
| `fin_scan` | 20 | 5 | — |
| `xmas_scan` | 20 | 5 | — |
| `ack_scan` | 20 | 5 | — |
| `synack_flood` | 200 | 1 | — |
| `ack_flood` | 1000 | 1 | — |
| `rst_injection` | 5 | 3 | — |
| `fin_injection` | 5 | 3 | — |
| `session_hijack` | 8 (score) | 10 | — |
| `sockstress` | 20 | 5 | 0.8 |
| `udp_flood` | 2000 | 1 | — |
| `udp_port_scan` | 20 | 5 | — |
| `dns_amplification` | 100 | 1 | — |
| `ntp_amplification` | 100 | 1 | — |
| `ssdp_reflection` | 100 | 1 | — |
| `memcached_amplification` | 50 | 1 | — |

---

## Database

### Schema overview

The schema is applied automatically on first container start via
`database/init.sql`.

| Table | Purpose |
|-------|---------|
| `attack_types` | Registry of detector module names and categories. Seeded by the sensor on first connection. |
| `attack_config` | Per-detector thresholds. Rows read by the sensor at startup as the highest-priority config layer, overriding the `.conf` file. Empty on first run — the `.conf` file applies until rows are inserted. |
| `attacker_profiles` | One row per unique `(source_ip, attack_type)` pair. Accumulates OS guess, IP class, reverse DNS, alert count, and packet count. |
| `attack_events` | Individual alert records — the core time-series data. Each alert references an attacker profile. |
| `sensor_sessions` | Start/stop records for each sensor invocation. Tracks interface, worker count, frame counts, and drop counters. Used for uptime and gap analysis. |
| `ban_list` | Prepared for the future response layer. Supports timed bans with `expires_at` and distinguishes automated sensor bans from manual operator bans via `created_by`. |

### Data flow

```
Alert fires in detector.feed()
        ↓
ap_record_alert()         update in-memory attacker profile
        ↓
log file write            immediate, synchronous
        ↓
db_log_alert()            enqueue (alert, segment) → 1024-slot ring buffer
                          returns immediately — worker thread never blocks
        ↓  (writer thread)
do_log_alert()
        ├── UPSERT attacker_profiles   (INSERT … ON DUPLICATE KEY UPDATE)
        └── INSERT attack_events
```

---

## Frame parsing: Ethernet → IP → TCP/UDP

Every captured frame passes through three stages in `parser.c`.

### Stage 1 — Ethernet (14 bytes)

Reads `ether_type`. Only `0x0800` (IPv4) is accepted; all other frames are
dropped immediately.

### Stage 2 — IPv4 (minimum 20 bytes)

Reads IHL, TTL, protocol, source IP, destination IP. Only protocol `6` (TCP) and
`17` (UDP) are forwarded. TTL is carried forward for OS fingerprinting.

### Stage 3 — TCP (minimum 20 bytes) or UDP (8 bytes)

TCP: extracts source/dest ports, sequence number, flags byte, window size, and
payload.  
UDP: extracts source/dest ports and payload length from the UDP header length
field (not the IP total length, to avoid counting Ethernet padding).

All multi-byte fields are converted from network byte order (`ntohs` / `ntohl`)
at parse time. Everything downstream works in host byte order.

---

## Support modules

### `capture_impl.c` — frame capture

Opens `AF_PACKET + SOCK_RAW + ETH_P_ALL`, enables promiscuous mode via
`SIOCGIFFLAGS/SIOCSIFFLAGS`, and runs `recvfrom()` in a loop. On shutdown it
disables promiscuous mode and closes the socket.

### `ring_buffer.c` — shared frame queue

1024-slot circular buffer, each slot up to 64 KB. Push is non-blocking (drops
and counts on full). Pop blocks on a condition variable. `ring_shutdown()`
broadcasts to wake all sleeping consumers.

### `worker_pool.c` — consumer thread pool

Each worker: `ring_pop()` → `parser_parse()` / `parser_parse_udp()` (no lock) →
acquire `process_lock` → detectors + profiler → release. A single worker per
second calls `tick()` on all detectors to expire stale entries.

### `attacker_profile.c` — per-IP intelligence

Collects TTL-based OS guess (Linux/Windows/macOS/Cisco), IP classification
(private/public/reserved/loopback/multicast), targeted service identification,
attack timeline, and pattern analysis. Written to `logs/ip/<ip>.profile` on clean
shutdown. Reverse DNS is resolved at shutdown to avoid blocking the capture path.

### `config_parser.c` — INI config parser

Reads `[section] key=value` files. Fields absent from the file keep their
compiled-in defaults. Max 32 sections, 8 keys each.

### `db_logger.c` — MySQL persistence

Uses `libmysqlclient` prepared statements for all writes. Alert writes are
**asynchronous**: `db_log_alert()` is non-blocking — it enqueues an
`(alert, segment)` pair into a 1024-slot ring buffer and returns immediately.
A dedicated writer thread (`db_writer_loop`) drains the queue and executes the
actual MySQL statements, keeping the capture/detection path latency-free. If
the queue is full the alert is dropped rather than stalling a worker thread.
Detects transparent reconnects via MySQL thread-id delta and re-prepares all
statements automatically. Graceful degradation: DB failures never interrupt
capture or file logging.

### `hash_utils.h` — shared hash functions

Header-only (`static inline`). Provides `ip_hash()`, `flow_hash()`, and
`port_set_add()` (65536-bit port bitset). Shared by 8 detectors.

---

## TCP detection modules

Every TCP module implements the `detector_t` interface:

```c
typedef struct {
    const char *name;
    int   (*init)(const detector_config_t *cfg);
    int   (*feed)(const tcp_segment_t *seg, alert_t *out);
    void  (*tick)(void);
    void  (*reset)(void);
    void  (*cleanup)(void);
} detector_t;
```

| Module | Key | Alert condition |
|--------|-----|----------------|
| `syn_flood` | dst_ip:dst_port | SYN count ≥ 200/s **and** ACK/SYN ratio < 0.2 |
| `port_scan` | src_ip | ≥ 20 unique dst ports with SYN in 5 s |
| `fin_scan` | src_ip | ≥ 20 unique dst ports with bare FIN in 5 s |
| `xmas_scan` | src_ip | ≥ 20 unique dst ports with FIN+PSH+URG in 5 s |
| `ack_scan` | src_ip | ≥ 20 unique dst ports with bare ACK in 5 s |
| `synack_flood` | dst_ip | ≥ 200 SYN+ACK to same victim in 1 s |
| `ack_flood` | dst_ip:dst_port | ≥ 1000 bare ACK to same endpoint in 1 s |
| `rst_injection` | full 4-tuple | ≥ 5 RST on same connection in 3 s |
| `fin_injection` | full 4-tuple | ≥ 5 FIN on same connection in 3 s |
| `session_hijack` | 4-tuple | suspicion score ≥ 8 in 10 s (TTL shift >10 hops + window shrink + SEQ anomaly) |
| `sockstress` | src→dst:port | ≥ 20 zero-window ACK **and** ≥ 80 % zero-window ratio in 5 s |

### Session hijack scoring

The `session_hijack` module accumulates a per-connection suspicion score from
three independent signals:

| Signal | Points | Trigger |
|--------|--------|---------|
| TTL shift | 3 | TTL changed by more than 10 hops from baseline |
| Window shrink | 2 | Advertised window fell below 1/4 of the established baseline **and** at least one TTL shift was already recorded on this flow |
| SEQ backward | 4 | Sequence number jumped behind the high-water mark **and** at least one TTL shift was already recorded on this flow |
| SEQ far ahead | 3 | Sequence number jumped > 200 000 bytes ahead |

Score ≥ 8 within the 10-second window triggers an alert.

Three signals are **gated on a prior TTL shift** on the same flow: TTL shift is the
only signal that proves the packet originated from a different network path.
Without it, a backward SEQ is almost certainly a TCP retransmission (2 retransmits
× 4 points would otherwise reach the threshold on any lossy connection), and
window oscillation is normal on active TLS sessions. Only a SEQ jump > 200 000
bytes forward remains unguarded — retransmissions go backward, not far ahead,
so that signal does not suffer from the same ambiguity.

Window *growth* (TCP slow-start) and CDN routing TTL jitter (≤ 10 hops) are
also explicitly not penalised.

---

## UDP detection modules

UDP modules use the same pattern but implement `udp_detector_t` (takes
`udp_segment_t*`):

| Module | Key | Alert condition |
|--------|-----|----------------|
| `udp_flood` | dst_ip:dst_port | ≥ 2000 UDP packets to same endpoint in 1 s |
| `udp_port_scan` | src_ip | ≥ 20 unique dst ports in 5 s |
| `dns_amplification` | dst_ip | ≥ 100 DNS responses (src port 53, payload ≥ 64 B) in 1 s |
| `ntp_amplification` | dst_ip | ≥ 100 NTP responses (src port 123, payload ≥ 100 B) in 1 s |
| `ssdp_reflection` | dst_ip | ≥ 100 SSDP responses (src port 1900, payload ≥ 100 B) in 1 s |
| `memcached_amplification` | dst_ip | ≥ 50 memcached responses (src port 11211, payload ≥ 100 B) in 1 s |

---

## Directory structure

```
packet_analyzer/
├── docker-compose.yml          # DB container only — sensor runs natively
├── database/
│   ├── Dockerfile              # FROM mysql:8.0 + init.sql
│   └── init.sql                # full schema (6 tables)
│
└── analyzer/                   # sensor source tree
    ├── Makefile                # build + db-start/db-stop/run targets
    ├── conf/
    │   └── thresholds.conf     # default detector thresholds
    ├── src/
    │   ├── main.c              # entry point, CLI, main loop, detector registration
    │   ├── capture_impl.c      # AF_PACKET raw socket, promiscuous mode
    │   ├── capture.h
    │   ├── parser.c            # Ethernet → IPv4 → TCP/UDP parser
    │   ├── parser.h            # tcp_segment_t, udp_segment_t, flag constants
    │   ├── attacker_profile.c  # per-IP OS fingerprint, timeline, service analysis
    │   ├── ring_buffer.c       # lock-free producer / blocking-consumer queue
    │   ├── worker_pool.c       # consumer thread pool
    │   ├── config_parser.c     # INI file parser
    │   └── db_logger.c         # MySQL persistence (libmysqlclient)
    │
    ├── modules/
    │   ├── detector.h          # detector_t, udp_detector_t, alert_t interfaces
    │   ├── hash_utils.h        # shared ip_hash, flow_hash, port bitset
    │   ├── syn_flood/
    │   ├── port_scan/
    │   ├── fin_scan/
    │   ├── xmas_scan/
    │   ├── ack_scan/
    │   ├── synack_flood/
    │   ├── ack_flood/
    │   ├── rst_injection/
    │   ├── fin_injection/
    │   ├── session_hijack/
    │   ├── sockstress/
    │   ├── udp_flood/
    │   ├── udp_port_scan/
    │   ├── dns_amplification/
    │   ├── ntp_amplification/
    │   ├── ssdp_reflection/
    │   └── memcached_amplification/
    │
    ├── test/
    │   ├── docker/             # attacker + target containers for integration tests
    │   │   ├── Dockerfile      # Kali Linux with nmap, hping3, scapy
    │   │   └── docker-compose.yml
    │   ├── manual/
    │   │   └── attacks/        # shell scripts — one per attack type + 11 false-positive sims
    │   └── automated/
    │       ├── conftest.py     # pytest fixtures (build, docker env, tcpwatch process)
    │       ├── test_flood_detectors.py
    │       ├── test_scan_detectors.py
    │       ├── test_udp_detectors.py
    │       └── test_false_positives.py  # false-alarm regression for all 17 detectors
    │
    └── logs/                   # created at runtime (gitignored)
        ├── <interface>.log
        └── ip/
            └── <address>.profile
```

---

## Logs and attacker profiles

### Alert log — `logs/<interface>.log`

One line per alert, flushed immediately:

```
[2025-04-01 14:32:11] [ALERT] [HIGH] [syn_flood] SYN flood detected: 847 SYNs, ratio=0.02 in 1s  src=192.168.1.45  dst=10.0.0.1:80
```

### Attacker profiles — `logs/ip/<address>.profile`

Written on clean shutdown (Ctrl+C or SIGTERM). Example:

```
=== Attacker Intelligence Report ===
IP Address  : 192.168.1.45
Hostname    : attacker.local
OS Guess    : Linux (TTL=64)
IP Class    : Private
Attack Types: syn_flood, port_scan
First Seen  : 2025-04-01 14:30:00
Last Seen   : 2025-04-01 14:35:22
Alert Count : 12
Packet Count: 47832
Goal        : Web server disruption (port 80)
Pattern     : Focused flood
```

Profiles are also written to the `attacker_profiles` and `attack_events` tables
in MySQL.

---

## Testing

The test suite runs tcpwatch on the host against two Docker containers (an
attacker and a target).

### Requirements

```bash
pip install pytest
sudo apt install docker.io docker-compose-plugin
```

### Run all tests

```bash
cd analyzer/test/automated
sudo pytest -v
```

### Test files

| File | What it tests |
|------|---------------|
| `test_flood_detectors.py` | SYN flood, ACK flood, SYN-ACK flood, RST/FIN injection, sockstress, session hijack |
| `test_scan_detectors.py` | SYN scan, FIN scan, XMAS scan, ACK scan |
| `test_udp_detectors.py` | UDP flood, UDP port scan, DNS/NTP/SSDP/memcached amplification |
| `test_false_positives.py` | False-alarm regression tests for all 17 detectors — legitimate traffic patterns that must NOT alert (session hijack CDN/slow-start/TTL scenarios; syn_flood high-ACK ratio; fin_scan FIN+ACK vs bare FIN; rst/fin injection below threshold; sockstress low zero-window ratio; UDP flood/scan below threshold; amplification detectors with sub-threshold payloads) |

---

## Future improvements

### Short term

- **Hot-reload via SIGHUP** — re-read `thresholds.conf` without restarting the
  sensor. The config parser and `register_detectors()` already support runtime
  re-initialization; signal handling needs to be wired up.

- **Response layer (Phase 4)** — enforce bans from the `ban_list` table using
  `libmnl` or `libnetfilter_queue` to insert iptables rules. The schema already
  has `ban_list` with expiry and `created_by` columns. The compiled-in
  `ban_duration` per detector is ready to drive this.

- **Hot-reload of DB config via SIGHUP** — `db_load_config()` is already
  called at startup to read `attack_config`. Wiring it to a SIGHUP handler
  would let operators push new thresholds to a running sensor without
  restarting it.

- **IPv6 support** — the parser currently drops non-IPv4 frames at the Ethernet
  stage. Adding an IPv6 parser path (skipping extension headers) and widening IP
  fields from `uint32_t` to a `union` would cover IPv6 traffic.

- **pcap replay mode** — add a `--replay <file.pcap>` flag to feed saved captures
  through the detection pipeline offline. Useful for tuning thresholds against
  real traffic without a live interface.

### Medium term

- **REST API backend** — the commented-out `api` service in `docker-compose.yml`
  is a planned FastAPI application that will query `attack_events`,
  `attacker_profiles`, and `sensor_sessions` to provide a web dashboard and allow
  operators to manage the ban list and detector configuration remotely.

- **Per-module alert cooldown** — once a detector crosses its threshold it fires
  on every subsequent packet in the same window. A per-entry cooldown flag (e.g.
  alert at most once per window per flow) would reduce log noise during sustained
  attacks without losing the initial alert.

- **Shared flow table** — detectors currently maintain independent per-module
  hash tables. A shared `flow_table` (connection state machine) would let
  detectors correlate data across multiple anomalies without duplicating state,
  and enable proper TCP state tracking (SYN→SYN-ACK→ACK handshake).

### Deployment — remote database server

The current setup runs MySQL locally as a container, which is convenient for
development. For production (e.g. a sensor on a network tap or router), you would
move the database to a dedicated remote server:

**On the database server:**

```bash
# docker-compose.yml — expose on a real port, restrict to sensor IP
services:
  db:
    image: mysql:8.0
    environment:
      MYSQL_ROOT_PASSWORD: <strong-password>
      MYSQL_DATABASE: tcpwatch_db
    ports:
      - "3306:3306"          # or bind to a specific IP
    volumes:
      - mysql_data:/var/lib/mysql
```

Create a dedicated MySQL user scoped to the sensor's IP:

```sql
CREATE USER 'tcpwatch'@'<sensor-ip>' IDENTIFIED BY '<strong-password>';
GRANT SELECT, INSERT, UPDATE ON tcpwatch_db.* TO 'tcpwatch'@'<sensor-ip>';
FLUSH PRIVILEGES;
```

Protect the connection with an SSH tunnel or a VPN (WireGuard) so MySQL is never
directly exposed to the internet.

**On the sensor host — run with remote DB credentials:**

```bash
TCPWATCH_DB_HOST=<db-server-ip> \
TCPWATCH_DB_PORT=3306 \
TCPWATCH_DB_USER=tcpwatch \
TCPWATCH_DB_PASS=<strong-password> \
TCPWATCH_DB_NAME=tcpwatch_db \
sudo -E ./tcpwatch -i eth0
```

With multiple sensors (e.g. one per network segment), they all write to the same
database. `sensor_sessions` ties each event back to the originating host and
interface, so the API can distinguish alerts by sensor.

```
Sensor A (network segment 1) ─────┐
                                   ├──→  MySQL server  ──→  FastAPI dashboard
Sensor B (network segment 2) ─────┘
```
