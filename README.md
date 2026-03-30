<p align="center">
  <strong>tcpwatch</strong><br>
  <em>Real-time TCP intrusion detection system written in C99</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/language-C99-blue?style=flat-square" alt="C99">
  <img src="https://img.shields.io/badge/platform-Linux-lightgrey?style=flat-square" alt="Linux">
  <img src="https://img.shields.io/badge/detectors-11-orange?style=flat-square" alt="11 detectors">
  <img src="https://img.shields.io/badge/dependencies-none-green?style=flat-square" alt="no deps">
</p>

---

## Table of contents

- [What is tcpwatch](#what-is-tcpwatch)
- [Quick start](#quick-start)
- [Docker](#-docker)
- [Detection threshold configuration](#-detection-threshold-configuration)
- [Frame parsing: Ethernet - IP - TCP](#-frame-parsing-ethernet--ip--tcp)
- [Architecture overview](#-architecture-overview)
- [Support modules](#-support-modules)
- [Attack detection modules](#-attack-detection-modules)
  - [SYN Flood](#1-syn-flood)
  - [Port Scan](#2-port-scan)
  - [FIN Scan](#3-fin-scan)
  - [XMAS Scan](#4-xmas-scan)
  - [ACK Scan](#5-ack-scan)
  - [SYN-ACK Flood](#6-syn-ack-flood)
  - [ACK Flood](#7-ack-flood)
  - [RST Injection](#8-rst-injection)
  - [FIN Injection](#9-fin-injection)
  - [Session Hijack](#10-session-hijack)
  - [Sockstress](#11-sockstress)
- [Directory structure](#-directory-structure)
- [Logs and attacker profiles](#-logs-and-attacker-profiles)
- [Penetration tests](#-penetration-tests)

---

## What is tcpwatch

`tcpwatch` is a terminal-based IDS (Intrusion Detection System).
It captures raw Ethernet frames from a network interface, parses them
all the way down to the TCP layer, and then runs every segment through
**11 detection modules** that look for known attack patterns.

All protocol parsing (Ethernet, IPv4, TCP) is written from scratch — no
external libraries.

The capture and processing pipeline is **multithreaded**: one dedicated
producer thread reads frames from the network card and places them into a
lock-free ring buffer, while a configurable pool of worker threads picks
them up, parses them, and feeds them through every detector and the
attacker profiler. This keeps the capture path fast even under heavy
detection load.

---

## Quick start

```bash
# Build
make

# Run (requires root or CAP_NET_RAW)
sudo ./tcpwatch -i eno1

# Run with a threshold config file
sudo ./tcpwatch -i eno1 -c conf/thresholds.conf

# Verbose mode — prints every TCP packet, not just alerts
sudo ./tcpwatch -i eno1 -v

# Set number of worker threads (default: 4)
sudo ./tcpwatch -i eno1 -w 8

# Help
./tcpwatch --help
```

### CLI options

| Flag | Description |
|------|-------------|
| `-i`, `--interface <name>` | Network interface to listen on (default: `eno1`) |
| `-c`, `--config <path>` | Path to the detection threshold config file |
| `-v`, `--verbose` | Print every TCP segment, not just alerts |
| `-w`, `--workers <n>` | Number of worker threads (default: 4, max: 32) |
| `-h`, `--help` | Show help |

---

## Docker

The project includes a Dockerfile so you can run tcpwatch on any machine
(e.g. macOS) without building on the host.

### Building the image

```bash
# From the project root
docker build -f Docker/Dockerfile -t tcpwatch .
```

### Running

```bash
# Listen on the host's network interface
docker run --rm -it --net=host --cap-add=NET_RAW tcpwatch -i eth0

# With a config file
docker run --rm -it --net=host --cap-add=NET_RAW \
    -v $(pwd)/conf:/app/conf \
    tcpwatch -i eth0 -c conf/thresholds.conf
```

| Docker flag | Why |
|-------------|-----|
| `--net=host` | Gives access to the host's network interfaces (required for frame capture) |
| `--cap-add=NET_RAW` | Permission to open a raw socket without full root |
| `-v $(pwd)/conf:/app/conf` | Mounts the config directory from the host |

> **Note (macOS):** Docker Desktop on macOS runs containers inside a lightweight
> Linux VM. The `--net=host` flag gives access to that VM's interfaces (e.g. `eth0`),
> not directly to macOS interfaces. Traffic going through the Docker network will
> still be visible.

---

## Detection threshold configuration

Detection thresholds can be loaded from an INI-style config file.
The default file is at `conf/thresholds.conf`.

### File format

```ini
# Comments start with #
# Each module has its own [section_name]

[syn_flood]
enabled=1
threshold=200
window_seconds=1
completion_ratio=0.2
ban_duration=300

[port_scan]
enabled=1
threshold=20
window_seconds=5
completion_ratio=0.0
ban_duration=600
```

### Available parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `enabled` | 0/1 | Enable or disable the module |
| `threshold` | uint32 | Trigger threshold — meaning depends on the module (packet count, unique ports, suspicion score) |
| `window_seconds` | uint32 | Detection time window in seconds |
| `completion_ratio` | float | Ratio used by `syn_flood` (ACK/SYN) and `sockstress` (zero-win/total) |
| `ban_duration` | uint32 | Ban duration in seconds (not yet implemented) |

### Default behavior

If the `-c` flag is not provided, tcpwatch uses the defaults compiled into the code.
If a config file is provided but a section or key is missing, the default value stays
unchanged.

### Default threshold values

| Module | threshold | window_seconds | completion_ratio | ban_duration |
|--------|-----------|----------------|------------------|--------------|
| `syn_flood` | 200 | 1 | 0.2 | 300 |
| `port_scan` | 20 | 5 | — | 600 |
| `fin_scan` | 20 | 5 | — | 600 |
| `xmas_scan` | 20 | 5 | — | 600 |
| `ack_scan` | 20 | 5 | — | 600 |
| `synack_flood` | 200 | 1 | — | 300 |
| `ack_flood` | 200 | 1 | — | 300 |
| `rst_injection` | 5 | 3 | — | 600 |
| `fin_injection` | 5 | 3 | — | 600 |
| `session_hijack` | 8 | 10 | — | 600 |
| `sockstress` | 20 | 5 | 0.8 | 600 |

---

## Frame parsing: Ethernet - IP - TCP

Every frame goes through three parsing stages in `parser.c`.
Here is exactly what gets extracted at each stage:

### Stage 1 — Ethernet frame (14 bytes)

```
 Bytes:   0        5  6       11  12  13
        +----------+----------+--------+
        | DST MAC  | SRC MAC  |  TYPE  |
        | 6 bytes  | 6 bytes  |2 bytes |
        +----------+----------+--------+
                                  |
                                  v
                          0x0800 = IPv4  -> accept
                          other  = drop
```

> **What we check:** The `ether_type` field. If it is not `0x0800` (IPv4),
> the frame is dropped — tcpwatch only analyzes IPv4 traffic.

### Stage 2 — IPv4 header (min. 20 bytes)

```
 Bytes:  14       15    16-17    18-19     20     21
        +--------+-----+--------+--------+------+----------+
        |VER+IHL |DSCP |TOTAL   |IDENT   | TTL  |PROTOCOL  | ...
        |        |     |LENGTH  |        |      |          |
        +--------+-----+--------+--------+------+----------+
           |                                |        |
           v                                v        v
     IHL x 4 = IP header           saved for      6 = TCP -> accept
     length (min 20 bytes)         attacker        other = drop
                                   profiling

 Bytes:  26-29       30-33
        +-----------+-----------+
        |  SRC IP   |  DST IP   |
        | 4 bytes   | 4 bytes   |
        +-----------+-----------+
              |            |
              v            v
         ntohl() ->    ntohl() ->
         host order    host order
```

> **What we check:** The `protocol` field must be `6` (TCP). The `version_ihl`
> field gives us the IP header length (can be larger than 20 when IP options
> are present). `TTL` is saved for OS fingerprinting of the attacker.

### Stage 3 — TCP header (min. 20 bytes)

```
 Offset from IP start:
        +----------+----------+----------+----------+
        | SRC PORT | DST PORT | SEQ NUM  | ACK NUM  |
        | 2 bytes  | 2 bytes  | 4 bytes  | 4 bytes  |
        +----------+----------+----------+----------+

        +----------+----------+----------+
        |DATA OFF  |  FLAGS   | WINDOW   |
        |+ reserved| 1 byte   |  SIZE    |
        +----------+----------+----------+
              |         |          |
              v         v          v
         TCP header  bitmask:    window size
         length      SYN ACK    (key for
                     RST FIN    sockstress)
                     PSH URG
                     ECE CWR
```

> **TCP flags — the main data that detectors operate on:**
>
> | Flag | Value | Meaning |
> |------|-------|---------|
> | `SYN` | `0x02` | Request to open a new connection |
> | `ACK` | `0x10` | Acknowledgement of received data |
> | `RST` | `0x04` | Immediate connection reset |
> | `FIN` | `0x01` | Graceful connection close |
> | `PSH` | `0x08` | Deliver data to the application immediately |
> | `URG` | `0x20` | Urgent data |

### Parsing result — `tcp_segment_t` structure

```c
typedef struct {
    uint32_t src_ip;         // source IP (host order)
    uint32_t dst_ip;         // destination IP (host order)
    uint16_t src_port;       // source port
    uint16_t dst_port;       // destination port
    uint32_t seq_num;        // sequence number
    uint32_t ack_num;        // acknowledgement number
    uint8_t  flags;          // TCP flags (SYN, ACK, RST, ...)
    uint16_t window_size;    // TCP window size
    uint8_t  ttl;            // TTL from IP header
    const uint8_t *payload;  // pointer to payload data
    uint16_t payload_len;    // payload length
} tcp_segment_t;
```

This structure is passed to every detector. Each module analyzes
different combinations of these fields.

---

## Architecture overview

tcpwatch uses a **multithreaded producer-consumer** architecture to separate
fast packet capture from heavier detection work:

```
         main()
           |
           |-- parse_args()              parse CLI (--interface, --config, --verbose, --workers)
           |-- install_signal_handlers() SIGINT/SIGTERM -> g_running = 0
           |-- log_open()                open logs/<interface>.log
           |-- config_load()             load thresholds from file (optional)
           |-- ap_init()                 initialize attacker profiler
           |-- register_detectors()      register 11 detection modules
           |-- ring_init()               allocate ring buffer (1024 slots)
           |-- worker_pool_start()       spawn N worker threads
           |-- capture_init()            open raw socket
           |
           |-- capture_loop() <--------- PRODUCER (main thread)
           |       |
           |       |   recvfrom() -> raw Ethernet frame
           |       |         |
           |       v         v
           |     on_frame(data, len)
           |       |
           |       +-- ring_push()       copy frame into ring buffer (non-blocking)
           |                             if ring is full -> drop frame, increment counter
           |
           |                    RING BUFFER (1024 x 64KB slots)
           |                    mutex + condvar synchronization
           |                             |
           |              +--------------+--------------+
           |              |              |              |
           |           Worker 1       Worker 2       Worker N
           |              |              |              |
           |              +-- ring_pop()               (blocks until data available)
           |              +-- parser_parse()           (parallel — stateless, no lock)
           |              +-- [lock process_mutex]
           |              |     +-- ap_feed_packet()   update attacker profile
           |              |     +-- detector.feed()    run all 11 detectors
           |              |     |     +-- alert?  -> printf + log_write + ap_record_alert
           |              |     +-- tick() (once/sec)  expire stale hash table entries
           |              +-- [unlock process_mutex]
           |
           |-- capture_destroy()         close socket
           |-- ring_shutdown()           wake all workers, let them drain and exit
           |-- worker_pool_stop()        join all worker threads
           |-- ap_dump_all()             resolve reverse DNS, write profiles to logs/ip/*.profile
           |-- cleanup detectors
           |-- config_free()
           |-- log_close()
           +-- exit
```

### Key design principles

- **The producer never blocks on consumers.** If the ring buffer is full, the
  frame is dropped and a counter is incremented. This keeps the capture thread
  at wire speed.
- **Parsing is parallel.** `parser_parse()` is stateless, so all workers can
  parse frames concurrently without any lock.
- **Detection is serialized.** Detectors use static hash tables (shared global
  state), so a `process_mutex` serializes `feed()`, `tick()`, and attacker profile
  updates. The throughput gain comes from decoupling capture from processing and
  from parallel parsing.
- **`main.c` knows nothing about specific attacks.** It only knows the `detector_t`
  interface and iterates over an array of detectors. Adding a new attack type means
  creating a new file in `modules/` and adding one line to the registration table.

---

## Support modules

### `capture_impl.c` — frame capture

| Aspect | Description |
|--------|-------------|
| **How it works** | Opens a raw socket with `AF_PACKET` + `SOCK_RAW` using protocol `ETH_P_ALL` |
| **Mode** | Enables **promiscuous mode** (`IFF_PROMISC`) — the NIC receives *all* frames, not just those addressed to it |
| **Loop** | `recvfrom()` in a loop -> callback `on_frame()` for each frame |
| **Buffer** | 65536 bytes — fits the maximum Ethernet frame size including jumbo frames |
| **Termination** | Checks the `g_running` flag (set to 0 by `SIGINT`/`SIGTERM`) |
| **Cleanup** | Disables promiscuous mode and closes the socket |

### `ring_buffer.c` — shared frame queue

| Aspect | Description |
|--------|-------------|
| **Capacity** | 1024 slots, each up to 64KB (power-of-2 for bitmask indexing) |
| **Push (producer)** | Non-blocking — copies frame into the next slot. If full, drops the frame and increments a drop counter |
| **Pop (consumers)** | Blocking — waits on a condition variable until a frame is available or shutdown is signaled |
| **Shutdown** | `ring_shutdown()` sets a flag and broadcasts to all waiting consumers so they can exit cleanly |
| **Memory** | Slots are heap-allocated (~64MB total). Freed on `ring_destroy()` |

### `worker_pool.c` — consumer thread pool

| Aspect | Description |
|--------|-------------|
| **Thread count** | Configurable via `-w` flag (default 4, max 32) |
| **Per-thread work** | `ring_pop()` -> `parser_parse()` (no lock) -> lock -> detectors + profiler -> unlock |
| **Locking** | `process_lock` serializes detector and profiler access. `log_lock` serializes log file writes |
| **Tick** | Whichever worker notices 1 second has passed calls `tick()` on all detectors (under `process_lock`) |

### `parser.c` — Ethernet - IP - TCP parsing

| Aspect | Description |
|--------|-------------|
| **Input** | Raw frame bytes + length |
| **Output** | A filled `tcp_segment_t` structure, or `-1` if the frame is not TCP/IPv4 |
| **Validation** | Checks minimum length at every stage (14B Eth, 20B IP, 20B TCP) |
| **Byte order** | Converts with `ntohs()`/`ntohl()` — network uses big-endian, CPU uses little-endian |
| **Helpers** | `parser_ip_to_str()` — IP to string, `parser_flags_to_str()` — flags to "SYN\|ACK" |

### `attacker_profile.c` — attacker IP profiling

| Aspect | Description |
|--------|-------------|
| **Trigger** | Every packet -> `ap_feed_packet()`, every alert -> `ap_record_alert()` |
| **Collects** | OS fingerprint (TTL -> Linux/Windows/macOS), IP classification (private/public/reserved/loopback), reverse DNS, timeline, attack types, targeted ports and services |
| **Output** | Files at `logs/ip/<address>.profile` with a full intelligence report |
| **Analysis** | Automatically determines the likely attack goal (Web/Database/SSH/...) and pattern (focused/wide scan/multi-vector) |
| **Reverse DNS** | Resolved at shutdown time via `getnameinfo()` to avoid blocking the capture path |

### `config_parser.c` — INI config parser

| Aspect | Description |
|--------|-------------|
| **Format** | Sections `[name]`, key-value pairs `key=value`, comments with `#` |
| **API** | `config_load(path)` -> load file, `config_get(section, &cfg)` -> get section settings, `config_free()` -> free memory |
| **Behavior** | Fields not present in the file remain unchanged — you can override only specific thresholds |
| **Limits** | Max 32 sections, 8 keys per section — enough for all detectors |

### `hash_utils.h` — shared hash functions

| Aspect | Description |
|--------|-------------|
| **Type** | Header-only (`static inline`) — no `.c` file, no extra compilation |
| **Functions** | `ip_hash()` — hash an IPv4 address, `flow_hash()` — hash a 3-tuple (src, dst, port), `port_set_add()` — 65536-bit port bitset |
| **Usage** | Shared by 8 detectors instead of duplicating the code in each module |

---

## Attack detection modules

Every module implements the same interface:

```c
typedef struct {
    const char *name;
    int   (*init)(const detector_config_t *cfg);
    int   (*feed)(const tcp_segment_t *seg, alert_t *out);  // 0=nothing, 1=alert
    void  (*tick)(void);     // cleanup every 1s
    void  (*reset)(void);
    void  (*cleanup)(void);
} detector_t;
```

---

### 1. SYN Flood

```
Attacker                            Server (victim)
    |                                  |
    +-- SYN ------------------------------>|
    +-- SYN ------------------------------>|  <- server allocates resources
    +-- SYN ------------------------------>|    for each SYN, waits for
    +-- SYN ------------------------------>|    an ACK that never comes
    +-- SYN ------------------------------>|
    :   (hundreds/second)                  :
```

| | Details |
|---|---|
| **What it analyzes** | TCP flags: counts `SYN` (without ACK), `SYN+ACK`, and bare `ACK` packets |
| **Key** | Destination IP + destination port (the attacked endpoint) |
| **How it works** | Calculates the `ACK/SYN` ratio — in normal traffic, every SYN gets an ACK. During a flood, most SYNs are never completed |
| **Alert condition** | `syn_count >= 200/s` **AND** `ack_count / syn_count < 0.2` |
| **Time window** | 1 second |

---

### 2. Port Scan

```
Attacker                            Target
    |                                |
    +-- SYN -> port 22 ---------------->|
    +-- SYN -> port 80 ---------------->|  <- different ports
    +-- SYN -> port 443 --------------->|    from the same IP
    +-- SYN -> port 3306 -------------->|
    +-- SYN -> port 8080 -------------->|
    :   (scanning)                      :
```

| | Details |
|---|---|
| **What it analyzes** | TCP flags: counts `SYN` (without ACK) packets — typical connection attempts |
| **Key** | Source IP (attacker) |
| **How it works** | Uses a **65536-bit bitset** (one bit per TCP port) to count unique destination ports |
| **Alert condition** | `unique_ports >= 20` within 5 seconds from one IP |
| **Time window** | 5 seconds |

---

### 3. FIN Scan

```
Attacker                            Target
    |                                |
    +-- FIN -> port 22 ---------------->| -> no response = port open
    +-- FIN -> port 80 ---------------->| -> RST = port closed
    +-- FIN -> port 443 --------------->|
    :                                   :
```

| | Details |
|---|---|
| **What it analyzes** | TCP flags: looks for packets with **only** the `FIN` flag set (no other flags) |
| **Key** | Source IP |
| **How it works** | Port bitset — same as port_scan but filters on different flags |
| **Alert condition** | `unique_ports >= 20` within 5 seconds |
| **Why it's an attack** | Normal TCP traffic never sends a bare FIN to a port with no existing connection |

---

### 4. XMAS Scan

```
Attacker                            Target
    |                                |
    +-- FIN+PSH+URG -> port 22 ------->|  <- "Christmas tree" — all
    +-- FIN+PSH+URG -> port 80 ------->|    three flags lit up
    +-- FIN+PSH+URG -> port 443 ------>|    at the same time
    :                                   :
```

| | Details |
|---|---|
| **What it analyzes** | TCP flags: looks for the combination `FIN + PSH + URG` **without** SYN/ACK/RST |
| **Key** | Source IP |
| **How it works** | Port bitset like port_scan/fin_scan |
| **Alert condition** | `unique_ports >= 20` within 5 seconds |
| **Why it's an attack** | The FIN+PSH+URG combination does not occur in normal TCP communication. Such a packet can bypass simple firewalls |

---

### 5. ACK Scan

```
Attacker                            Target
    |                                |
    +-- ACK -> port 22 ---------------->| -> RST = port unfiltered
    +-- ACK -> port 80 ---------------->| -> no response = port filtered
    +-- ACK -> port 443 --------------->|
    :                                   :
```

| | Details |
|---|---|
| **What it analyzes** | TCP flags: looks for packets with **only** the `ACK` flag set (nothing else) |
| **Key** | Source IP |
| **How it works** | Port bitset — counts unique destination ports |
| **Alert condition** | `unique_ports >= 20` within 5 seconds |
| **Why it's an attack** | Used to map firewall rules. A bare ACK without a prior handshake should not go to many different ports |

---

### 6. SYN-ACK Flood

```
Attacker        Multiple servers         Victim
    |                 |                      |
    +- SYN ---------->|                      |  (spoofed src = victim)
    |                 +-- SYN+ACK ---------->|
    +- SYN ---------->|                      |
    |                 +-- SYN+ACK ---------->|  <- reflection attack
    :                 :                      :
```

| | Details |
|---|---|
| **What it analyzes** | TCP flags: counts packets with flags `SYN + ACK` |
| **Key** | **Destination** IP (the reflection victim) |
| **How it works** | Counts SYN+ACK packets arriving at one destination IP — a normal host does not receive hundreds of SYN+ACK without sending SYN first |
| **Alert condition** | `synack_count >= 200` within 1 second |
| **Time window** | 1 second |

---

### 7. ACK Flood

```
Attacker                            Server (victim)
    |                                  |
    +-- ACK ------------------------------>| port 80
    +-- ACK ------------------------------>| port 80
    +-- ACK ------------------------------>| port 80  <- same port,
    +-- ACK ------------------------------>| port 80    high volume
    :   (hundreds/second)                  :
```

| | Details |
|---|---|
| **What it analyzes** | TCP flags: counts packets with **only** the `ACK` flag set |
| **Key** | Destination IP + destination port (endpoint) |
| **Difference from ACK Scan** | ACK Scan = many **different** ports (reconnaissance). ACK Flood = **same** port, high volume (DoS) |
| **Alert condition** | `ack_count >= 200` to one endpoint within 1 second |
| **Time window** | 1 second |

---

### 8. RST Injection

```
Host A <------ established connection ------> Host B
                        |
               Attacker | (spoofs Host A's IP)
                        |
                        +-- RST ----------------> Host B
                        +-- RST ----------------> Host B  <- killing
                        +-- RST ----------------> Host B    the connection
```

| | Details |
|---|---|
| **What it analyzes** | TCP flags: counts packets with the `RST` flag set (RST may appear with ACK) |
| **Key** | (source IP, destination IP, destination port) — a specific connection |
| **How it works** | A normal connection reset sends **1 RST**. Multiple RSTs to the same flow = injection attempt |
| **Alert condition** | `rst_count >= 5` for the same connection within 3 seconds |
| **Time window** | 3 seconds |

---

### 9. FIN Injection

```
Host A <------ established connection ------> Host B
                        |
               Attacker | (spoofs Host A's IP)
                        |
                        +-- FIN ----------------> Host B
                        +-- FIN+ACK ------------> Host B  <- forcing
                        +-- FIN ----------------> Host B    connection close
```

| | Details |
|---|---|
| **What it analyzes** | TCP flags: counts packets with the `FIN` flag (FIN, FIN+ACK, FIN+PSH+ACK) — excludes SYN and RST |
| **Key** | (source IP, destination IP, destination port) — a specific connection |
| **Difference from FIN Scan** | FIN Scan = bare FIN to **many ports** (reconnaissance). FIN Injection = many FINs to the **same** connection (disruption) |
| **Alert condition** | `fin_count >= 5` for the same connection within 3 seconds |
| **Time window** | 3 seconds |

---

### 10. Session Hijack

```
Host A <------ established connection ------> Host B
                        |
               Attacker | (impersonates Host A)
                        |
                        +-- ACK + data ---------> Host B
                        |   TTL = 47 (!)            <- suddenly different TTL
                        |   window = 8192 (!)        <- different TCP window
                        |   SEQ = rolled back (!)    <- sequence number out of range
```

| | Details |
|---|---|
| **What it analyzes** | Multiple fields at once: `TTL`, `window_size`, `seq_num` — compares against the connection's baseline |
| **Key** | Full 4-tuple: (src_ip, src_port, dst_ip, dst_port) |
| **Scoring mechanism** | Each anomaly adds suspicion points: |

| Anomaly | Condition | Points |
|---------|-----------|--------|
| **TTL change** | Difference > 3 hops from baseline | +3 |
| **Window change** | Changed 4x or more | +2 |
| **SEQ backward** | Sequence number went behind the high-water mark | +4 |
| **SEQ far jump** | SEQ jumped by > 200KB forward | +3 |

| | |
|---|---|
| **Alert condition** | `total_score >= 8` within 10 seconds (= at least 2 strong anomalies) |
| **Time window** | 10 seconds |
| **Why it works** | A real host keeps stable TTL, window, and sequential SEQ numbers. An attacker on a different machine has different TTL (different route), different window (different OS/config), and must guess SEQ numbers |

---

### 11. Sockstress

```
Attacker                            Server (victim)
    |                                  |
    +-- SYN ------------------------------>|
    |<------------------------------ SYN+ACK --+
    +-- ACK (window=0) ------------------>|  <- handshake OK, but window = 0
    |                                  |    server holds the connection
    |         (repeat hundreds of times)  |    and waits for the window
    |                                  |    to open — which never happens
    :                                  :    -> resource exhaustion
```

| | Details |
|---|---|
| **What it analyzes** | TCP flags: looks for bare `ACK` + the `window_size` field |
| **Key** | (source IP -> destination IP, destination port) |
| **How it works** | Counts ACKs with `window_size <= 4` (effectively zero). Calculates the ratio of zero-window ACKs to all ACKs |
| **Alert condition** | `zero_window_ack >= 20` **AND** `zero_window / total_ack >= 80%` |
| **Time window** | 5 seconds |
| **Why it works** | A normal host almost never sends window=0 (only under extreme memory pressure — rare and short-lived). Constant zero-window ACKs to one service = sockstress |

---

## Module summary

```
                   +---------------------------------------------------+
                   |           CATEGORY: SCANNING                      |
                   |                                                   |
                   |  port_scan    SYN -> many ports                   |
                   |  fin_scan     FIN -> many ports                   |
                   |  xmas_scan    FIN+PSH+URG -> many ports           |
                   |  ack_scan     ACK -> many ports                   |
                   +---------------------------------------------------+
                   +---------------------------------------------------+
                   |           CATEGORY: FLOOD (DoS)                   |
                   |                                                   |
                   |  syn_flood      SYN -> one endpoint, high volume  |
                   |  synack_flood   SYN+ACK -> reflection to victim   |
                   |  ack_flood      ACK -> one endpoint, high volume  |
                   |  sockstress     ACK(win=0) -> TCB exhaustion      |
                   +---------------------------------------------------+
                   +---------------------------------------------------+
                   |           CATEGORY: INJECTION                     |
                   |                                                   |
                   |  rst_injection   many RST -> same connection      |
                   |  fin_injection   many FIN -> same connection      |
                   +---------------------------------------------------+
                   +---------------------------------------------------+
                   |           CATEGORY: SESSION HIJACK                |
                   |                                                   |
                   |  session_hijack  TTL + window + SEQ anomalies     |
                   +---------------------------------------------------+
```

---

## Directory structure

```
tcpwatch/
|-- src/
|   |-- main.c                  # entry point, CLI, producer loop, detector registration
|   |-- capture_impl.c          # raw socket AF_PACKET, promiscuous mode
|   |-- capture.h               # capture interface
|   |-- parser.c                # Ethernet->IP->TCP parser (hand-written, from scratch)
|   |-- parser.h                # header structs + tcp_segment_t
|   |-- ring_buffer.c           # lock-based ring buffer (producer-consumer queue)
|   |-- ring_buffer.h           # ring buffer interface
|   |-- worker_pool.c           # consumer thread pool (pthreads)
|   |-- worker_pool.h           # worker pool interface
|   |-- config_parser.c         # INI config file parser
|   |-- config_parser.h         # config_load/get/free interface
|   |-- attacker_profile.c      # attacker IP profiling + reverse DNS
|   +-- attacker_profile.h
|
|-- modules/
|   |-- detector.h              # shared detector_t + alert_t interface
|   |-- detector.c              # helper (alert_level_str)
|   |-- hash_utils.h            # shared hash functions (header-only)
|   |-- syn_flood/              # SYN flood detection
|   |-- port_scan/              # port scan detection
|   |-- fin_scan/               # FIN scan detection
|   |-- xmas_scan/              # XMAS scan detection
|   |-- ack_scan/               # ACK scan detection
|   |-- synack_flood/           # SYN-ACK flood (reflection) detection
|   |-- ack_flood/              # ACK flood detection
|   |-- rst_injection/          # RST injection detection
|   |-- fin_injection/          # FIN injection detection
|   |-- session_hijack/         # TCP session hijack detection
|   +-- sockstress/             # sockstress attack detection
|
|-- conf/
|   +-- thresholds.conf         # detection thresholds (INI format)
|
|-- Docker/
|   +-- Dockerfile              # production image (multi-stage build)
|
|-- test/
|   |-- automated/              # automated tests (pytest)
|   |   |-- conftest.py         # fixtures: building, containers, tcpwatch runner
|   |   |-- requirements.txt    # Python dependencies (pytest)
|   |   |-- test_flood_detectors.py
|   |   +-- test_scan_detectors.py
|   |-- manual/                 # manual tests (attack scripts)
|   |   |-- start_containers.sh
|   |   +-- attacks/            # scripts that generate attacks (hping3, nmap, scapy)
|   |       |-- syn_flood.sh
|   |       |-- syn_scan.sh
|   |       |-- fin_scan.sh
|   |       |-- xmas_scan.sh
|   |       |-- ack_scan.sh
|   |       |-- ack_flood.sh
|   |       |-- synack_flood.sh
|   |       |-- rst_injection.sh
|   |       |-- fin_injection.sh
|   |       |-- sockstress.sh
|   |       +-- session_hijack.sh
|   +-- docker/                 # Docker for test environment
|       |-- Dockerfile          # attacker image (Kali Linux + tools)
|       +-- docker-compose.yml  # test network (attacker + target)
|
|-- logs/                       # (created automatically at runtime)
|   |-- eno1.log                # alert log per interface
|   +-- ip/
|       +-- 10.0.0.5.profile    # attacker IP profile
|
|-- Makefile
|-- compile_commands.json
+-- README.md
```

---

## Logs and attacker profiles

### Alert log — `logs/<interface>.log`

```
[2026-03-22 18:30:45] tcpwatch started on interface: eno1  workers=4
[2026-03-22 18:30:47] [ALERT] [HIGH] [syn_flood] SYN flood detected: 420 SYN ...  src=10.0.0.5  dst=192.168.1.1:80
[2026-03-22 18:30:48] [ALERT] [MEDIUM] [port_scan] Port scan detected: 25 unique ports ...  src=10.0.0.5  dst=0.0.0.0:0
[2026-03-22 18:31:02] tcpwatch stopped cleanly
```

### Attacker profile — `logs/ip/<address>.profile`

```
======================================================
  ATTACKER PROFILE: 10.0.0.5
======================================================

[IP Information]
  Address        : 10.0.0.5
  Reverse DNS    : attacker.example.com
  Classification : Private (10.0.0.0/8)

[OS Fingerprint]
  TTL observed   : 55
  TTL initial    : 64 (estimated)
  Hops estimated : 9
  Window size    : 29200
  OS guess       : Linux

[Timeline]
  First seen     : 2026-03-22 18:30:45
  Last seen      : 2026-03-22 18:31:02
  Duration       : 17 seconds
  Total packets  : 4820
  Total alerts   : 156
  Alert frequency: 9.18 alerts/sec

[Severity Distribution]
  INFO           : 0
  LOW            : 0
  MEDIUM         : 36
  HIGH           : 120
  CRITICAL       : 0

[Attack Types]
  syn_flood        : 120 alerts  (first: 2026-03-22 18:30:47  last: 2026-03-22 18:31:02)
  port_scan        : 36 alerts   (first: 2026-03-22 18:30:48  last: 2026-03-22 18:30:55)

[Targeted Services]
  port 80     HTTP              [Web]             hits: 84
  port 22     SSH               [Remote-access]   hits: 36
  port 3306   MySQL             [Database]        hits: 36

[Likely Attack Goal]
  Primary target category: Web
  Assessment: targeting web servers (HTTP/HTTPS)

[Attack Pattern Analysis]
  Pattern: Full reconnaissance — multiple methods and targets
  Intensity: High (>10 alerts/sec) — likely scripted attack
```

---

## Penetration tests

The `test/` directory contains integration tests in two flavors: **automated**
(pytest) and **manual** (bash scripts). Both use an isolated Docker environment
to generate real network attacks.

### Requirements

- **Docker** and **Docker Compose** installed on the host
- **Python 3** with `pytest` (`pip install -r test/automated/requirements.txt`)
- **sudo** without a password (tcpwatch needs `CAP_NET_RAW` to open a raw socket)
- C compiler (GCC) — automated tests run `make` before starting

### Test architecture

Tests use two Docker containers connected by a bridge network (`172.28.0.0/16`):

| Container | IP | Role |
|-----------|-----|------|
| `tcpwatch_attacker` | `172.28.0.10` | Kali Linux with nmap, hping3, scapy — generates attacks |
| `tcpwatch_target` | `172.28.0.20` | Ubuntu — attack target |

tcpwatch runs on the host and listens on the bridge interface (`br-<id>`),
capturing traffic between the containers.

### Automated tests (pytest)

Since tcpwatch needs root for raw sockets, the test fixture starts it with `sudo`
internally. Run pytest as a regular user:

```bash
# Install pytest
pip install -r test/automated/requirements.txt

# Run all tests
pytest test/automated/ -v

# Only scan detection tests
pytest test/automated/test_scan_detectors.py -v

# Only flood/injection tests
pytest test/automated/test_flood_detectors.py -v

# A specific test
pytest test/automated/test_scan_detectors.py::TestPortScan -v
```

### Manual tests

```bash
# Start the test containers
cd test/manual && bash start_containers.sh

# Run an attack manually inside the container
docker exec tcpwatch_attacker bash /attacks/syn_flood.sh
```

### What happens when you run pytest

1. `pytest` automatically builds tcpwatch (`make clean && make`)
2. Builds and starts Docker containers (`docker compose up -d`)
3. For each test:
   - Starts tcpwatch on the bridge interface (with `sudo`, internally)
   - Runs the attack script inside the attacker container (e.g. `hping3`, `nmap`, `scapy`)
   - Waits for traffic to be processed
   - Stops tcpwatch (`SIGINT`) and parses the logs
   - Checks that the right detection module generated an alert
4. After all tests finish, the Docker environment is torn down (`docker compose down -v`)

### Available tests

| File | Tested modules | Attack tool |
|------|----------------|-------------|
| `test_scan_detectors.py` | port_scan, fin_scan, xmas_scan, ack_scan | nmap (`-sS`, `-sF`, `-sX`, `-sA`) |
| `test_flood_detectors.py` | syn_flood, ack_flood, synack_flood, rst_injection, fin_injection, sockstress, session_hijack | hping3, scapy |

### Attack scripts

Scripts in `test/manual/attacks/` are copied into the attacker container and
executed via `docker exec`. Each script generates a specific traffic pattern:

| Script | Attack |
|--------|--------|
| `syn_flood.sh` | SYN flood (hping3) |
| `syn_scan.sh` | SYN scan (nmap -sS) |
| `fin_scan.sh` | FIN scan (nmap -sF) |
| `xmas_scan.sh` | XMAS scan (nmap -sX) |
| `ack_scan.sh` | ACK scan (nmap -sA) |
| `ack_flood.sh` | ACK flood (hping3) |
| `synack_flood.sh` | SYN+ACK reflection (scapy) |
| `rst_injection.sh` | RST injection (scapy) |
| `fin_injection.sh` | FIN injection (scapy) |
| `sockstress.sh` | Sockstress zero-window (scapy) |
| `session_hijack.sh` | TTL/window/SEQ anomalies (scapy) |

### Troubleshooting

- **"Bridge interface not found"** — Docker has not created the bridge interface yet. Check if the containers are running: `docker ps`
- **No alerts in logs** — check that tcpwatch has permissions (`sudo`). Check `logs/<interface>.log`
- **Container timeout** — Docker may need more time to pull images. Start manually: `docker compose -f test/docker/docker-compose.yml up -d`
- **pytest not found** — install it: `pip install -r test/automated/requirements.txt`

---

<p align="center">
  <strong>tcpwatch</strong> — educational IDS written from scratch in C99<br>
  No external libraries for protocol parsing. No magic. Just bytes.
</p>
