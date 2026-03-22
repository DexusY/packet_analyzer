# CLAUDE.md — tcpwatch

Context file for Claude. Describes the project, conventions, and rules for working with the codebase.

---

## What this project is

`tcpwatch` is a hobby IDS (Intrusion Detection System) written in **C (C99)**.
It captures raw Ethernet frames from a network interface, parses them by hand
(Ethernet → IPv4 → TCP), and feeds every TCP segment through **11 detection
modules** that look for known attack patterns.

The program runs as a foreground CLI process (daemonization not yet implemented).
The project exists to learn low-level networking, protocol parsing, and
systems software architecture.

---

## Language and standard

- **C99** — no C++, no compiler extensions beyond `__attribute__((packed))`
- Compiler: `gcc` with flags `-std=c99 -D_DEFAULT_SOURCE -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wpedantic -O2`
- Target OS: Linux (Ubuntu/Debian), requires `CAP_NET_RAW` or running as root

---

## Actual directory structure

```
tcpwatch/
├── src/
│   ├── main.c                  # entry point, CLI (getopt_long), main loop,
│   │                           #   signal handlers, log_write(), detector registration
│   ├── capture_impl.c          # AF_PACKET raw socket, promiscuous mode, capture loop
│   ├── capture.h               # capture_t, capture_init/loop/destroy interface
│   ├── parser.c                # hand-written Ethernet→IPv4→TCP parser
│   ├── parser.h                # header structs, tcp_segment_t, flag constants
│   ├── attacker_profile.c      # per-IP profiling: OS fingerprint, attack timeline,
│   │                           #   target analysis, dumps to logs/ip/*.profile
│   └── attacker_profile.h
│
├── modules/
│   ├── detector.h              # detector_t interface, alert_t, detector_config_t,
│   │                           #   alert_level_t enum
│   ├── detector.c              # alert_level_str() helper
│   │
│   ├── syn_flood/              # SYN flood (volume of SYN + low ACK/SYN ratio)
│   ├── port_scan/              # SYN to many unique dst ports from one src IP
│   ├── fin_scan/               # bare FIN to many unique dst ports
│   ├── xmas_scan/              # FIN+PSH+URG to many unique dst ports
│   ├── ack_scan/               # bare ACK to many unique dst ports
│   ├── synack_flood/           # SYN+ACK reflection flood (keyed on dst/victim)
│   ├── ack_flood/              # bare ACK flood to one endpoint (volume)
│   ├── rst_injection/          # repeated RST to same connection flow
│   ├── fin_injection/          # repeated FIN to same connection flow
│   ├── session_hijack/         # TTL + window + SEQ anomalies on a 4-tuple flow
│   └── sockstress/             # zero-window ACKs to exhaust server TCB
│
├── logs/                       # created at runtime
│   ├── <interface>.log         # timestamped alert log
│   └── ip/
│       └── <address>.profile   # per-attacker intelligence report
│
├── .vscode/
│   ├── c_cpp_properties.json   # IntelliSense config
│   └── settings.json           # C/C++ extension settings
│
├── Makefile
├── compile_commands.json       # for IDE IntelliSense (keep in sync with Makefile)
├── README.md                   # full documentation in Polish
└── .claude/
    └── CLAUDE.md               # this file
```

---

## Detector interface — inviolable convention

Every detector **must** implement this interface and export only one public
function: `<module>_detector()` which returns a filled `detector_t`.

```c
// modules/detector.h — actual current interface
typedef struct {
    const char *name;
    int   (*init)(const detector_config_t *cfg);
    int   (*feed)(const tcp_segment_t *seg, alert_t *out);  // 0 = no alert, 1 = alert
    void  (*tick)(void);       // called once per second — expire stale entries
    void  (*reset)(void);      // wipe all state
    void  (*cleanup)(void);    // same as reset (prepare for shutdown)
} detector_t;
```

`main.c` iterates over a `detector_t[]` array and calls `feed()` — it knows nothing
about the logic of any specific detector. Adding a new attack type = new directory in
`modules/` + registration in `register_detectors()` in `main.c`. Nothing more.

### Detector config

All detectors receive the same `detector_config_t` but interpret fields differently:

```c
typedef struct {
    int      enabled;
    uint32_t threshold;          // meaning varies: packet count, unique ports, score
    uint32_t window_seconds;     // detection time window
    float    completion_ratio;   // used by syn_flood (ACK/SYN) and sockstress (zero-win/total)
    uint32_t ban_duration;       // seconds (not yet enforced — no ban_list yet)
} detector_config_t;
```

### Alert structure

```c
typedef struct {
    alert_level_t level;         // INFO, LOW, MEDIUM, HIGH, CRITICAL
    const char   *module;        // string literal, e.g. "syn_flood"
    char          description[256];
    uint32_t      src_ip;        // attacker (0 if not applicable)
    uint32_t      dst_ip;        // victim
    uint16_t      dst_port;      // targeted port (0 if not applicable)
} alert_t;
```

---

## Current detector inventory (11 modules)

| Module | Category | Key | Trigger condition |
|--------|----------|-----|-------------------|
| `syn_flood` | Flood | dst_ip:dst_port | SYN count >= 200/s AND ACK/SYN ratio < 0.2 |
| `port_scan` | Scan | src_ip | >= 20 unique dst ports with SYN in 5s |
| `fin_scan` | Scan | src_ip | >= 20 unique dst ports with bare FIN in 5s |
| `xmas_scan` | Scan | src_ip | >= 20 unique dst ports with FIN+PSH+URG in 5s |
| `ack_scan` | Scan | src_ip | >= 20 unique dst ports with bare ACK in 5s |
| `synack_flood` | Flood | dst_ip | >= 200 SYN+ACK to same victim in 1s |
| `ack_flood` | Flood | dst_ip:dst_port | >= 200 bare ACK to same endpoint in 1s |
| `rst_injection` | Injection | src→dst:port | >= 5 RST to same connection in 3s |
| `fin_injection` | Injection | src→dst:port | >= 5 FIN to same connection in 3s |
| `session_hijack` | Hijack | full 4-tuple | suspicion score >= 8 in 10s (TTL/win/SEQ anomalies) |
| `sockstress` | Flood | src→dst:port | >= 20 zero-window ACK AND >= 80% ratio in 5s |

---

## Hash table pattern

All detectors use the same open-addressing hash table pattern:
- Power-of-2 size with bitmask (`& TABLE_MASK`)
- `occupied` flag per entry
- Linear probing on collision
- Window expiry: entry reset when `now - window_start >= window_seconds`
- Stale eviction in `tick()`: entries older than `2 × window_seconds` are freed

Scan detectors (port_scan, fin_scan, xmas_scan, ack_scan) additionally use a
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
ap_feed_packet(seg);

// constants and macros — SCREAMING_SNAKE_CASE
#define SF_TABLE_SIZE  4096
#define TCP_SYN        0x02

// local variables and struct fields — snake_case, no prefix
uint32_t src_ip;
time_t   window_start;
```

### Internal naming conventions for detectors
Each detector uses a 2-3 letter prefix for all static symbols to avoid collisions:
`sf_` (syn_flood), `ps_` (port_scan), `fs_` (fin_scan), `xs_` (xmas_scan),
`as_` (ack_scan), `saf_` (synack_flood), `af_` (ack_flood), `ri_` (rst_injection),
`fi_` (fin_injection), `sh_` (session_hijack), `ss_` (sockstress).

### Error handling
```c
// Functions that can fail return int: 0=success, -1=error
// Error message printed before return
int capture_init(capture_t *cap, const char *interface) {
    if (!cap || !interface) return -1;
    // ...
}
```

### Memory
- No dynamic allocation in detectors — all tables are static arrays
- No VLAs — stack size known at compile time
- `memset(entry, 0, sizeof(*entry))` to reset entries (preserving key fields after)

### Network headers
```c
// Always use fixed-size types from <stdint.h>
uint32_t src_ip;    // not: unsigned int
uint16_t src_port;  // not: unsigned short

// Always convert from network byte order on read
uint16_t port = ntohs(tcphdr->source);
uint32_t ip   = ntohl(iphdr->saddr);
```

---

## Hard prohibitions — never do these

```
✗ Do not use system() for iptables calls in final code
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
```

---

## Build system

```bash
make            # build tcpwatch binary
make clean      # remove all .o files and binary
```

**Important:** When adding a new source file, update **three** things:
1. `Makefile` — add to `SRCS`
2. `compile_commands.json` — add a new entry (for IDE IntelliSense)
3. `src/main.c` — `#include` the header and register in `register_detectors()`

---

## How to add a new detector

1. Create `modules/<name>/<name>.h` and `modules/<name>/<name>.c`
2. Header exports one function: `detector_t <name>_detector(void);`
3. Implementation uses static table + static config, implements all 5 interface functions
4. In `main.c`: include the header, configure `detector_config_t`, register in `register_detectors()`
5. Update `Makefile` SRCS and `compile_commands.json`
6. Run `make` — must compile with zero warnings

---

## Logging and output

Currently two output paths:
- **Terminal:** `printf()` in `main.c` for alerts and verbose mode
- **Log file:** `log_write()` in `main.c` → `logs/<interface>.log` (append, immediate flush)
- **Attacker profiles:** `ap_dump_all()` on shutdown → `logs/ip/<address>.profile`

Future: replace printf/log_write with a proper `logger_write()` module
that supports syslog, log levels, and rotation.

---

## Configuration — tcpwatch.conf (planned, not yet implemented)

Format: key=value, comments via `#`, sections via `[name]`.

```ini
[general]
interface=eth0
mode=monitor
log_level=info

[syn_flood]
enabled=true
threshold=200
window_seconds=1
completion_ratio=0.2
ban_duration=300

[port_scan]
enabled=true
threshold=20
window_seconds=5
ban_duration=600
```

Currently all config is hardcoded in `register_detectors()`.

---

## Sensitive files

The project stores no secrets in code. The `logs/` directory is gitignored.

---

## External dependencies

| Library | Purpose | Status |
|---------|---------|--------|
| none | packet capture | `AF_PACKET` raw socket (hand-written) |
| none | TCP/IP parsing | hand-written — educational goal |
| none | hash tables | hand-written open-addressing tables |

Zero external dependencies. Everything is from scratch.

---

## Implementation status (roadmap)

```
[x] Phase 0 — Skeleton
      raw socket → print TCP headers to stdout

[~] Phase 1 — Foundation (partially done)
      [x] signal handlers (SIGINT/SIGTERM)
      [x] Ethernet→IP→TCP parser
      [x] basic log file output (logs/<interface>.log)
      [ ] daemonization (fork/setsid/pidfile)
      [ ] multi-level logger module

[~] Phase 2 — Connection state (partially done)
      [x] lightweight per-connection tracking in session_hijack detector
      [ ] shared flow_table (hash map) for all detectors
      [ ] TCP state machine

[x] Phase 3 — Detectors (11 implemented)
      [x] syn_flood        [x] synack_flood
      [x] port_scan        [x] ack_flood
      [x] fin_scan         [x] rst_injection
      [x] xmas_scan        [x] fin_injection
      [x] ack_scan         [x] session_hijack
      [x] sockstress

[x] Phase 3.5 — Attacker profiling
      [x] OS fingerprint from TTL + window size
      [x] IP classification (private/public/loopback/etc.)
      [x] attack timeline and frequency analysis
      [x] targeted service identification (port → service → category)
      [x] per-IP profile files (logs/ip/*.profile)

[ ] Phase 4 — Response layer
      ban_list with expiry
      operating modes (monitor/alert/enforce)
      iptables integration

[ ] Phase 5 — CLI and configuration
      tcpwatch.conf parser
      SIGHUP reload
      --replay mode for pcap files
```

---

## GOTCHAS

Things that have caused confusion or wasted time during development.
Read these before making changes.

### 1. VS Code IntelliSense does not pick up compile flags automatically

**Problem:** Even with a correct `compile_commands.json`, the C/C++ extension
may not see `-D_DEFAULT_SOURCE -D_POSIX_C_SOURCE=200809L`, causing false errors
on `struct sigaction`, `SA_RESTART`, `localtime_r`, etc.

**Fix:** The project has `.vscode/c_cpp_properties.json` with explicit `defines`
and `compilerPath`. If errors persist after editing this file, **reload the VS Code
window** (Ctrl+Shift+P → "Reload Window"). The extension caches aggressively.

### 2. compile_commands.json must be updated manually

The Makefile does **not** auto-generate `compile_commands.json`. When adding a new
`.c` file, you must add the entry by hand. Forgetting this causes IntelliSense to
not recognize the new file's includes/defines.

### 3. Detector static tables consume stack/BSS — not heap

All detector hash tables are `static` arrays in BSS. Scan detectors with 65536-bit
port bitsets use ~2MB each (`256 entries × 8192 bytes`). This is fine for a single
process but be aware of total memory if adding more scan-type detectors.

Current total BSS for all detectors: roughly 12MB. This is acceptable on modern
systems but would matter on embedded targets.

### 4. Detectors fire repeatedly once threshold is crossed

Once a detector crosses its threshold, `evaluate()` returns 1 on **every subsequent
packet** in the same time window (because the counter only goes up). This means
alerts can be very noisy during an active attack. A future improvement would be
a "cooldown" or "alert-once-per-window" flag.

### 5. ACK scan vs ACK flood — same flag, different logic

Both match bare ACK packets (`flags == TCP_ACK`). The difference:
- **ack_scan** keys on `src_ip` and counts **unique destination ports** (recon)
- **ack_flood** keys on `dst_ip:dst_port` and counts **total packets** (DoS)

If you add a new detector that matches bare ACKs, be explicit about which
dimension you are counting to avoid overlap.

### 6. FIN scan vs FIN injection — same flag, different semantics

- **fin_scan** matches `flags == TCP_FIN` (bare FIN only) and counts unique dst ports
- **fin_injection** matches `flags & TCP_FIN` (FIN can combine with ACK/PSH) and
  counts per-connection volume

The filter expressions look similar but differ: `==` (exact) vs `&` (bitmask).
Be careful when reading or modifying flag checks.

### 7. Session hijack detector needs TTL — added to tcp_segment_t

The parser was extended to copy `ip->ttl` into `tcp_segment_t.ttl`. If you modify
the parser or the segment struct, make sure TTL is still populated — `session_hijack`
and `attacker_profile` depend on it for OS fingerprinting.

### 8. Byte order: ntohl/ntohs at parse time, host order everywhere else

`parser_parse()` converts all multi-byte fields to host order. After that point,
**all code works in host order**. Never call `ntohl()`/`ntohs()` outside of
`parser.c` — if you see raw network-order values downstream, it's a bug.

### 9. `make` says "Nothing to be done" after a fresh build

This is normal — all object files are up to date. Use `make clean && make` to
force a full rebuild. This is not an error.

### 10. attacker_profile.c writes files only on clean shutdown

`ap_dump_all()` is called in `main()` after the capture loop exits. If the process
is killed with `SIGKILL` (kill -9), profiles are lost. Always stop with `Ctrl+C`
(SIGINT) or `SIGTERM` for a clean shutdown that writes profiles.

### 11. Hash table full = silent drop

All detectors return `NULL` from `table_find_or_insert()` when the table is full,
and `feed()` returns 0 (no alert). There is no warning. If you suspect missed
detections under heavy load, increase `*_TABLE_SIZE` (must be power of 2).

### 12. Window expiry race in flood detectors

If an attack starts at the very end of a window and the window expires before
the threshold is reached, the counters reset and the attack goes undetected in
that window. This is by design (simplicity over accuracy) but means thresholds
should be set conservatively.

### 13. The old C++ files are deleted but git tracks them

The project was converted from C++ to C. Git status shows deleted `.cpp` and
`.hpp` files. These are intentionally removed — do not recreate them.
