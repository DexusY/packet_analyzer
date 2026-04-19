# CLAUDE.md — tcpwatch

Context file for Claude. Describes the project, conventions, and rules for working with the codebase.

---

## What this project is

`tcpwatch` is a hobby IDS (Intrusion Detection System) written in **C (C99)**.
It captures raw Ethernet frames from a network interface, parses them by hand
(Ethernet → IPv4 → TCP/UDP), and feeds every segment through **17 detection
modules** (11 TCP, 6 UDP) that look for known attack patterns.

Alert events are persisted to a **MySQL database** running in a Docker container.
The sensor itself runs natively on the host — it must use `AF_PACKET` raw sockets
which are scoped to the host network namespace and cannot run inside a container.

The program supports daemonization (`-d` flag) and a configurable worker thread
pool (`-w` flag).

---

## Language and standard

- **C99** — no C++, no compiler extensions beyond `__attribute__((packed))`
- Compiler: `gcc` with flags `-std=c99 -D_DEFAULT_SOURCE -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wpedantic -O2`
- Target OS: Linux (Ubuntu/Debian), requires `CAP_NET_RAW` or running as root

---

## Actual directory structure

```
packet_analyzer/          ← repo root
├── docker-compose.yml    # database container only (sensor runs natively)
├── database/
│   ├── Dockerfile        # FROM mysql:8.0 + init.sql
│   └── init.sql          # full schema: attack_types, attack_config,
│                         #   attacker_profiles, attack_events,
│                         #   sensor_sessions, ban_list
│
└── analyzer/             ← sensor source tree (this directory)
    ├── Makefile           # build + db-start / db-stop / run targets
    ├── conf/
    │   └── thresholds.conf  # default detector thresholds (layer 2 of 3)
    ├── src/
    │   ├── main.c            # entry point, CLI (getopt_long), main loop,
    │   │                     #   signal handlers, log_write(), detector registration,
    │   │                     #   make_config() three-layer config resolution
    │   ├── capture_impl.c    # AF_PACKET raw socket, promiscuous mode, capture loop
    │   ├── capture.h         # capture_t, capture_init/loop/destroy interface
    │   ├── parser.c          # hand-written Ethernet→IPv4→TCP/UDP parser
    │   ├── parser.h          # tcp_segment_t, udp_segment_t, flag constants
    │   ├── attacker_profile.c  # per-IP profiling: OS fingerprint, attack timeline,
    │   │                       #   target analysis, dumps to logs/ip/*.profile
    │   ├── attacker_profile.h
    │   ├── db_logger.c       # MySQL persistence: alert events, attacker profiles,
    │   │                     #   sensor sessions; db_load_config() reads attack_config
    │   ├── db_logger.h
    │   ├── ring_buffer.c     # lock-free producer / blocking-consumer frame queue
    │   ├── ring_buffer.h
    │   ├── worker_pool.c     # consumer thread pool (parses + runs detectors)
    │   ├── worker_pool.h
    │   ├── config_parser.c   # INI file parser for thresholds.conf
    │   └── config_parser.h
    │
    ├── modules/
    │   ├── detector.h        # detector_t (TCP), udp_detector_t (UDP),
    │   │                     #   alert_t, detector_config_t, alert_level_t
    │   ├── detector.c        # alert_level_str() helper
    │   ├── hash_utils.h      # shared: ip_hash, flow_hash, port_set_add (header-only)
    │   │
    │   ├── syn_flood/        # SYN flood
    │   ├── port_scan/        # SYN scan to many ports
    │   ├── fin_scan/         # bare FIN to many ports
    │   ├── xmas_scan/        # FIN+PSH+URG to many ports
    │   ├── ack_scan/         # bare ACK to many ports
    │   ├── synack_flood/     # SYN+ACK reflection flood
    │   ├── ack_flood/        # bare ACK flood to one endpoint
    │   ├── rst_injection/    # repeated RST on same flow
    │   ├── fin_injection/    # repeated FIN on same flow
    │   ├── session_hijack/   # TTL shift + window shrink + SEQ anomaly scoring
    │   ├── sockstress/       # zero-window ACK exhaustion
    │   ├── udp_flood/        # UDP packet flood to one endpoint
    │   ├── udp_port_scan/    # UDP probes to many ports from one IP
    │   ├── dns_amplification/   # spoofed DNS responses flooding victim
    │   ├── ntp_amplification/   # spoofed NTP responses flooding victim
    │   ├── ssdp_reflection/     # spoofed SSDP responses flooding victim
    │   └── memcached_amplification/  # spoofed memcached responses flooding victim
    │
    ├── test/
    │   ├── docker/
    │   │   ├── Dockerfile         # Kali Linux: nmap, hping3, python3-scapy
    │   │   └── docker-compose.yml # attacker (172.28.0.10) + target (172.28.0.20)
    │   ├── manual/
    │   │   └── attacks/           # one .sh script per attack type + false-positive sims
    │   └── automated/
    │       ├── conftest.py            # pytest fixtures (build, docker, tcpwatch process)
    │       ├── test_flood_detectors.py
    │       ├── test_scan_detectors.py
    │       ├── test_udp_detectors.py
    │       └── test_false_positives.py  # regression: legitimate traffic must NOT alert
    │
    ├── compile_commands.json  # for IDE IntelliSense (keep in sync with Makefile)
    ├── .vscode/
    │   ├── c_cpp_properties.json
    │   └── settings.json
    └── .claude/
        └── CLAUDE.md          # this file
```

---

## Detector interfaces — inviolable convention

There are **two** detector interfaces, one for TCP and one for UDP. Both follow
the same pattern and must export exactly one public function.

### TCP detector

```c
// modules/detector.h
typedef struct {
    const char *name;
    int   (*init)(const detector_config_t *cfg);
    int   (*feed)(const tcp_segment_t *seg, alert_t *out);  // 0=no alert, 1=alert
    void  (*tick)(void);      // called once per second — expire stale entries
    void  (*reset)(void);     // wipe all state
    void  (*cleanup)(void);   // same as reset (prepare for shutdown)
} detector_t;

// export function signature
detector_t <name>_detector(void);
```

### UDP detector

```c
typedef struct {
    const char *name;
    int   (*init)(const detector_config_t *cfg);
    int   (*feed)(const udp_segment_t *seg, alert_t *out);  // 0=no alert, 1=alert
    void  (*tick)(void);
    void  (*reset)(void);
    void  (*cleanup)(void);
} udp_detector_t;

// export function signature
udp_detector_t <name>_detector(void);
```

`main.c` holds separate `detector_t[]` and `udp_detector_t[]` arrays. Adding a
new attack type = new directory in `modules/` + one row in the appropriate
registration table in `register_detectors()`.

### Detector config

All detectors receive the same `detector_config_t`:

```c
typedef struct {
    int      enabled;
    uint32_t threshold;        // meaning varies: packet count, unique ports, score
    uint32_t window_seconds;   // detection time window
    float    completion_ratio; // syn_flood (ACK/SYN ratio), sockstress (zero-win ratio)
    uint32_t ban_duration;     // seconds — not yet enforced
} detector_config_t;
```

### Alert structure

```c
typedef struct {
    alert_level_t level;        // INFO, LOW, MEDIUM, HIGH, CRITICAL
    const char   *module;       // string literal, e.g. "syn_flood"
    char          description[256];
    uint32_t      src_ip;       // attacker (0 if not applicable)
    uint32_t      dst_ip;       // victim
    uint16_t      dst_port;     // targeted port (0 if not applicable)
} alert_t;
```

---

## Current detector inventory (17 modules)

### TCP (11)

| Module | Category | Key | Trigger condition |
|--------|----------|-----|-------------------|
| `syn_flood` | Flood | dst_ip:dst_port | SYN count >= 200/s AND ACK/SYN ratio < 0.2 |
| `port_scan` | Scan | src_ip | >= 20 unique dst ports with SYN in 5s |
| `fin_scan` | Scan | src_ip | >= 20 unique dst ports with bare FIN in 5s |
| `xmas_scan` | Scan | src_ip | >= 20 unique dst ports with FIN+PSH+URG in 5s |
| `ack_scan` | Scan | src_ip | >= 20 unique dst ports with bare ACK in 5s |
| `synack_flood` | Flood | dst_ip | >= 200 SYN+ACK to same victim in 1s |
| `ack_flood` | Flood | dst_ip:dst_port | >= 200 bare ACK to same endpoint in 1s |
| `rst_injection` | Injection | full 4-tuple | >= 5 RST to same connection in 3s |
| `fin_injection` | Injection | full 4-tuple | >= 5 FIN to same connection in 3s |
| `session_hijack` | Hijack | full 4-tuple | suspicion score >= 8 in 10s |
| `sockstress` | Flood | src→dst:port | >= 20 zero-window ACK AND >= 80% ratio in 5s |

### UDP (6)

| Module | Category | Key | Trigger condition |
|--------|----------|-----|-------------------|
| `udp_flood` | Flood | dst_ip:dst_port | >= 500 UDP packets to same endpoint in 1s |
| `udp_port_scan` | Scan | src_ip | >= 20 unique dst ports in 5s |
| `dns_amplification` | Amplification | dst_ip | >= 100 DNS responses (src:53, payload >= 64B) in 1s |
| `ntp_amplification` | Amplification | dst_ip | >= 100 NTP responses (src:123, payload >= 100B) in 1s |
| `ssdp_reflection` | Amplification | dst_ip | >= 100 SSDP responses (src:1900, payload >= 100B) in 1s |
| `memcached_amplification` | Amplification | dst_ip | >= 50 memcached responses (src:11211, payload >= 100B) in 1s |

### session_hijack scoring detail

| Signal | Points | Trigger |
|--------|--------|---------|
| TTL shift | 3 | TTL changed by more than **10 hops** from baseline |
| Window shrink | 2 | Window fell below 1/4 of established baseline |
| SEQ backward | 4 | SEQ number behind the high-water mark |
| SEQ far ahead | 3 | SEQ jumped > 200 000 bytes beyond high-water mark |

Score >= 8 fires the alert. Window **growth** (TCP slow-start) is explicitly
not penalised. TTL_SHIFT_MAX is 10 (not 3) to tolerate CDN/anycast routing.

---

## Three-layer config priority chain

`make_config()` in `main.c` resolves each detector's config at startup:

```
1. Compiled-in defaults         (lowest priority — always applied)
2. conf/thresholds.conf         (overlay — if -c flag was given)
3. database attack_config table (overlay — if DB connected and row exists)
```

DB wins over file wins over defaults. If `attack_config` has no row for a
module, the file/default applies unchanged. On first run (empty `attack_config`)
everything comes from the `.conf` file exactly as before.

`db_load_config()` in `db_logger.c` implements layer 3. It uses the in-process
`g_at_cache` (populated during `db_init()`) to resolve module name → id without
an extra query, then runs a prepared SELECT on `attack_config`.

---

## Hash table pattern

All detectors use the same open-addressing hash table pattern:
- Power-of-2 size with bitmask (`& TABLE_MASK`)
- `occupied` flag per entry
- Linear probing on collision
- Window expiry: entry reset when `now - window_start >= window_seconds`
- Stale eviction in `tick()`: entries older than `2 × window_seconds` are freed

Scan detectors (port_scan, fin_scan, xmas_scan, ack_scan, udp_port_scan) use a
**65536-bit port bitset** (8192 bytes) per entry to track unique destination ports.

---

## Coding conventions

### Naming
```c
// types and structs — snake_case with _t suffix
typedef struct { ... } flow_key_t;

// functions — module_action or module_action_object
capture_init(cap, iface);
parser_parse(frame, len, out);

// constants and macros — SCREAMING_SNAKE_CASE
#define SF_TABLE_SIZE  4096
#define TCP_SYN        0x02

// local variables and struct fields — snake_case, no prefix
uint32_t src_ip;
time_t   window_start;
```

### Internal naming conventions for detectors

Each detector uses a 2-3 letter prefix for all static symbols:

| Prefix | Module |
|--------|--------|
| `sf_` | syn_flood |
| `ps_` | port_scan |
| `fs_` | fin_scan |
| `xs_` | xmas_scan |
| `as_` | ack_scan |
| `saf_` | synack_flood |
| `af_` | ack_flood |
| `ri_` | rst_injection |
| `fi_` | fin_injection |
| `sh_` | session_hijack |
| `ss_` | sockstress |
| `uf_` | udp_flood |
| `ups_` | udp_port_scan |
| `da_` | dns_amplification |
| `na_` | ntp_amplification |
| `sr_` | ssdp_reflection |
| `ma_` | memcached_amplification |

### Error handling
```c
// Functions that can fail return int: 0=success, -1=error
int capture_init(capture_t *cap, const char *interface) {
    if (!cap || !interface) return -1;
    // ...
}
```

### Memory
- No dynamic allocation in detectors — all tables are static arrays
- No VLAs — stack size known at compile time
- `memset(entry, 0, sizeof(*entry))` to reset entries

### Network headers
```c
// Always use fixed-size types from <stdint.h>
uint32_t src_ip;    // not: unsigned int
uint16_t src_port;  // not: unsigned short

// Convert from network byte order at parse time only (in parser.c)
// Everything downstream works in host byte order — never call ntohl/ntohs outside parser.c
```

---

## Hard prohibitions — never do these

```
✗ Do not use system() for iptables calls
  → target: libmnl or libnetfilter_queue

✗ Do not block an IP based on a single packet
  → always requires a time window + threshold

✗ Do not hardcode IP addresses or thresholds in detector logic
  → use detector_config_t values passed via init()

✗ Do not block 127.0.0.0/8 or addresses on the whitelist
  → check before any future ban_list_add()

✗ Do not commit with compiler warnings
  → -Wall -Wextra -Wpedantic must pass cleanly

✗ Do not add external dependencies for protocol parsing
  → hand-written parsing is the educational goal

✗ Do not use printf() inside detectors
  → detectors return alerts via the feed() interface; main.c handles output

✗ Do not run the sensor inside Docker
  → AF_PACKET is scoped to a network namespace; a containerised sensor
    only sees the container's virtual eth0, not the host's real interface
```

---

## Build system

```bash
make              # build tcpwatch binary
make clean        # remove all .o files and binary
make db-start     # start MySQL container, wait until healthy
make db-stop      # stop MySQL container (data volume preserved)
make run          # build + db-start + run with local DB credentials
make run IFACE=wlan0  # same on a different interface
```

**When adding a new source file, update three things:**
1. `Makefile` — add to `SRCS`
2. `compile_commands.json` — add entry (for IDE IntelliSense)
3. `src/main.c` — `#include` the header and register in `register_detectors()`

---

## How to add a new TCP detector

1. Create `modules/<name>/<name>.h` and `modules/<name>/<name>.c`
2. Header exports one function: `detector_t <name>_detector(void);`
3. Implementation: static table + static config, implements all 5 interface functions
4. In `main.c`: include header, add row to `defs[]` in `register_detectors()`
5. Update `Makefile` SRCS and `compile_commands.json`
6. Run `make` — must compile with zero warnings

## How to add a new UDP detector

Same steps but:
- Export `udp_detector_t <name>_detector(void);`
- `feed()` takes `const udp_segment_t *seg`
- Add row to `udp_defs[]` in `register_detectors()` (separate from `defs[]`)

---

## Logging and output

Three output paths:

| Path | Mechanism | Notes |
|------|-----------|-------|
| Terminal | `printf()` in `main.c` | Suppressed with `-q` or `-d` |
| Log file | `log_write()` → `logs/<interface>.log` | Append, immediate flush |
| MySQL | `db_log_alert()` in `db_logger.c` | Best-effort — DB failure never blocks capture |

Attacker profiles are written to `logs/ip/<address>.profile` on clean shutdown
only (`ap_dump_all()` called after the capture loop exits). `SIGKILL` skips this.

---

## Configuration

Thresholds are resolved via a three-layer chain (see above). The `.conf` file
format is INI-style:

```ini
[syn_flood]
enabled=1
threshold=200
window_seconds=1
completion_ratio=0.2
ban_duration=300
```

Missing keys keep compiled-in defaults. The database `attack_config` table can
override any module — insert a row and it takes effect on the next startup.

---

## External dependencies

| Library | Purpose |
|---------|---------|
| `libmysqlclient` | MySQL persistence (`db_logger.c`) — build: `mysql_config --cflags`, link: `mysql_config --libs` |
| none | Everything else — packet capture, parsing, hash tables all hand-written |

`libmysqlclient-dev` (build) and `libmariadb3` (runtime) on Debian/Ubuntu.

---

## Implementation status

```
[x] Phase 0 — Skeleton
      raw socket → print TCP headers to stdout

[x] Phase 1 — Foundation
      [x] signal handlers (SIGINT/SIGTERM)
      [x] Ethernet→IP→TCP/UDP parser
      [x] log file output (logs/<interface>.log)
      [x] daemonization (fork/setsid/pidfile, -d flag)
      [ ] multi-level logger module (syslog, log levels, rotation)

[~] Phase 2 — Connection state (partially done)
      [x] lightweight per-connection tracking in session_hijack
      [ ] shared flow_table for all detectors
      [ ] full TCP state machine

[x] Phase 3 — Detectors
      [x] 11 TCP detectors
      [x] 6 UDP detectors

[x] Phase 3.5 — Attacker profiling
      [x] OS fingerprint (TTL), IP classification, reverse DNS
      [x] attack timeline, targeted service identification
      [x] per-IP profile files (logs/ip/*.profile)

[x] Phase 3.6 — Database persistence
      [x] MySQL schema (6 tables)
      [x] alert events + attacker profiles written on each alert
      [x] sensor session tracking (start/stop, frame/drop counters)
      [x] three-layer config: defaults → .conf file → attack_config table

[ ] Phase 4 — Response layer
      ban_list enforcement via libmnl / libnetfilter_queue
      operating modes: monitor / alert / enforce

[ ] Phase 5 — CLI and configuration
      SIGHUP reload (re-read .conf + re-query attack_config)
      --replay mode for pcap files
```

---

## GOTCHAS

Things that have caused confusion or wasted time. Read before making changes.

### 1. VS Code IntelliSense does not pick up compile flags automatically

Even with a correct `compile_commands.json`, the C/C++ extension may not see
`-D_DEFAULT_SOURCE -D_POSIX_C_SOURCE=200809L`. Fix: the project has
`.vscode/c_cpp_properties.json` with explicit `defines`. If errors persist,
reload the VS Code window (Ctrl+Shift+P → "Reload Window").

### 2. compile_commands.json must be updated manually

The Makefile does not auto-generate it. Forgetting to add a new `.c` file causes
IntelliSense to not recognize its includes.

### 3. Detector static tables are in BSS — not heap

Scan detectors with 65536-bit port bitsets use ~2 MB each. Current total BSS
for all 17 detectors: roughly 15 MB. Acceptable on modern systems.

### 4. Detectors fire repeatedly once threshold is crossed

`evaluate()` returns 1 on every subsequent packet in the same window once the
counter exceeds the threshold. Alerts can be noisy during active attacks.
Future: per-entry cooldown / alert-once-per-window flag.

### 5. ACK scan vs ACK flood — same flag, different logic

Both match `flags == TCP_ACK`. The difference:
- `ack_scan` keys on `src_ip`, counts unique destination ports (recon)
- `ack_flood` keys on `dst_ip:dst_port`, counts total packets (DoS)

### 6. FIN scan vs FIN injection — same flag, different semantics

- `fin_scan` uses `flags == TCP_FIN` (exact match — bare FIN only)
- `fin_injection` uses `flags & TCP_FIN` (bitmask — FIN+ACK also matches)

### 7. Session hijack — TTL and window/SEQ thresholds after false-alarm fixes

`TTL_SHIFT_MAX` is **10** (not 3). CDN/anycast routing shifts TTL by up to
10 hops legitimately. Window shift only fires on **shrinkage** (new window
< base / 4), not growth — TCP slow-start legitimately grows the window 4–10×.

Both `WEIGHT_WIN_SHIFT` and `WEIGHT_SEQ_BACKWARD` are now **gated on
`ttl_shifts > 0`**: neither contributes to the suspicion score unless a TTL
shift has already been seen on the same flow. Reason: without a TTL change
there is no evidence the packet came from a different host. Backward SEQ
alone is almost always a TCP retransmission; window oscillation alone is
normal on active TLS connections. Only `WEIGHT_SEQ_FAR_AHEAD` (SEQ jump
> 200 KB forward) remains unguarded — retransmissions go backward, not
far forward, so that signal doesn't suffer from the same ambiguity.

Do not remove the TTL guards without testing against real CDN download traffic
and connections with packet loss.

### 8. UDP payload length — use UDP header, not IP total length

`parser_parse_udp()` computes payload length from the UDP header's own length
field, not from `ip->total_length`. Ethernet frames are padded to 64 bytes, so
using the IP length inflates `payload_len` for small UDP datagrams, causing
false positives in amplification detectors (which check `payload_len >= N`).

### 9. Byte order: ntohl/ntohs at parse time, host order everywhere else

Both `parser_parse()` and `parser_parse_udp()` convert all multi-byte fields
to host order. Never call `ntohl()`/`ntohs()` outside of `parser.c`.

### 10. DB must be initialized before register_detectors()

`db_load_config()` is called inside `make_config()` which runs during
`register_detectors()`. In `main.c`, `db_init()` must come before
`register_detectors()`. This ordering is correct — do not swap them.

### 11. db_load_config is a no-op when DB is unavailable

If `db_init()` failed, `g_conn` is NULL and `db_load_config()` returns -1
immediately, leaving the caller's `detector_config_t` unchanged. The `.conf`
file / compiled defaults stay in effect. This is intentional graceful degradation.

### 12. attacker_profile.c writes files only on clean shutdown

`ap_dump_all()` runs after the capture loop exits. `SIGKILL` (kill -9) skips
it. Always stop with Ctrl+C (SIGINT) or SIGTERM.

### 13. Hash table full = silent drop

All detectors return NULL from `table_find_or_insert()` when the table is full,
`feed()` returns 0 (no alert). If you suspect missed detections under heavy
load, increase `*_TABLE_SIZE` (must be power of 2).

### 14. Window expiry race in flood detectors

An attack that starts at the very end of a window may not reach the threshold
before the window resets. By design — set thresholds conservatively.

### 15. rst_injection / fin_injection require a full 4-tuple key

Both detectors key on `(src_ip, src_port, dst_ip, dst_port)`. Using only a
3-tuple `(src_ip, dst_ip, dst_port)` (i.e. omitting `src_port`) merges all
connections from one host to the same server:port into a single counter.
A browser closing 5 HTTPS connections each with one RST would reach the
default threshold of 5 and produce a false alarm.
`src_port` must be part of the key — the hash uses `flow_hash4` from
`hash_utils.h` for this reason.
