#include "sockstress.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * Sockstress attack detection.
 *
 * Sockstress is a resource-exhaustion DoS that abuses TCP's window
 * mechanism:
 *
 *   1. Attacker completes the 3-way handshake normally (SYN → SYN+ACK → ACK).
 *   2. In the completing ACK (and all subsequent packets), the attacker
 *      advertises window size = 0.
 *   3. The server holds the connection open, periodically sending
 *      zero-window probes, waiting for the client to open its window.
 *   4. The attacker never opens the window.  Each connection ties up
 *      kernel memory (socket buffer, TCB) indefinitely.
 *   5. Repeat thousands of times → server runs out of file descriptors
 *      or memory.
 *
 * Detection strategy:
 *
 *   Track (src_ip → dst_ip:dst_port) pairs.  For each pair, count:
 *
 *   a) Handshake ACKs: bare ACK packets (no SYN/FIN/RST/PSH) that look
 *      like the 3rd step of a handshake.  We can't perfectly distinguish
 *      these from mid-connection ACKs without a flow table, but sockstress
 *      generates many of them in rapid succession.
 *
 *   b) Zero-window ACKs: subset of (a) where window_size == 0 or is
 *      very small (<=4 bytes — essentially non-functional).
 *
 *   If the *ratio* of zero-window ACKs to total ACKs from one source to
 *   a single endpoint is high, AND the absolute count exceeds a threshold,
 *   raise an alert.
 *
 *   Normal hosts almost never send window=0 except under genuine memory
 *   pressure (rare and transient).  A sustained stream of zero-window
 *   connections to the same service is the hallmark of sockstress.
 */

#define SS_TABLE_SIZE 4096
#define SS_TABLE_MASK (SS_TABLE_SIZE - 1)

/* A window this small is effectively zero — no useful data can be sent. */
#define TINY_WINDOW   4

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t dst_port;

    uint32_t ack_count;         /* total bare ACKs in window */
    uint32_t zero_win_count;    /* ACKs with window <= TINY_WINDOW */
    time_t   window_start;

    int      occupied;
} ss_entry_t;

static detector_config_t ss_cfg;
static ss_entry_t        ss_table[SS_TABLE_SIZE];

static uint32_t flow_hash(uint32_t src, uint32_t dst, uint16_t port)
{
    uint64_t v = ((uint64_t)src * 2654435761ULL) ^
                 ((uint64_t)dst * 40499ULL) ^
                 ((uint64_t)port * 65537ULL);
    v = (v ^ (v >> 16)) * 0x45d9f3b;
    v =  v ^ (v >> 16);
    return (uint32_t)v;
}

static ss_entry_t *table_find_or_insert(uint32_t src, uint32_t dst, uint16_t port)
{
    uint32_t idx = flow_hash(src, dst, port) & SS_TABLE_MASK;

    for (uint32_t i = 0; i < SS_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & SS_TABLE_MASK;
        ss_entry_t *e = &ss_table[slot];

        if (!e->occupied) {
            memset(e, 0, sizeof(*e));
            e->src_ip   = src;
            e->dst_ip   = dst;
            e->dst_port = port;
            e->occupied = 1;
            return e;
        }
        if (e->src_ip == src && e->dst_ip == dst && e->dst_port == port)
            return e;
    }
    return NULL;
}

static int evaluate(const ss_entry_t *e, alert_t *out)
{
    /* Need a minimum number of zero-window ACKs before alerting. */
    if (e->zero_win_count < ss_cfg.threshold) return 0;

    /* Check the ratio — sockstress will be almost 100% zero-window.
       Use completion_ratio field as the minimum zero-window ratio
       (e.g. 0.8 = 80% of ACKs must be zero-window). */
    float ratio = (e->ack_count > 0)
                ? (float)e->zero_win_count / (float)e->ack_count
                : 0.0f;

    if (ratio < ss_cfg.completion_ratio) return 0;

    alert_level_t level;
    if (e->zero_win_count > ss_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (e->zero_win_count > ss_cfg.threshold * 4) level = ALERT_HIGH;
    else                                                level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level    = level;
    out->module   = "sockstress";
    out->src_ip   = e->src_ip;
    out->dst_ip   = e->dst_ip;
    out->dst_port = e->dst_port;

    snprintf(out->description, sizeof(out->description),
             "Sockstress attack detected: %u zero-window ACKs out of %u total "
             "(ratio=%.2f) to endpoint in %us window (threshold=%u)",
             e->zero_win_count, e->ack_count, ratio,
             ss_cfg.window_seconds, ss_cfg.threshold);
    return 1;
}

static int ss_init(const detector_config_t *cfg)
{
    ss_cfg = *cfg;
    memset(ss_table, 0, sizeof(ss_table));
    return 0;
}

static int ss_feed(const tcp_segment_t *seg, alert_t *out)
{
    if (!ss_cfg.enabled) return 0;

    /* Only bare ACK packets — the packets sockstress sends after the
       handshake and as keep-alives.  Exclude SYN, FIN, RST, PSH. */
    if (seg->flags != TCP_ACK) return 0;

    ss_entry_t *e = table_find_or_insert(seg->src_ip, seg->dst_ip, seg->dst_port);
    if (!e) return 0;

    time_t now = time(NULL);
    if (e->window_start == 0) e->window_start = now;

    if (now - e->window_start >= (time_t)ss_cfg.window_seconds) {
        uint32_t s_src  = e->src_ip;
        uint32_t s_dst  = e->dst_ip;
        uint16_t s_port = e->dst_port;
        memset(e, 0, sizeof(*e));
        e->src_ip       = s_src;
        e->dst_ip       = s_dst;
        e->dst_port     = s_port;
        e->occupied     = 1;
        e->window_start = now;
    }

    e->ack_count++;

    if (seg->window_size <= TINY_WINDOW)
        e->zero_win_count++;

    return evaluate(e, out);
}

static void ss_tick(void)
{
    time_t now = time(NULL);
    for (uint32_t i = 0; i < SS_TABLE_SIZE; i++) {
        ss_entry_t *e = &ss_table[i];
        if (e->occupied && now - e->window_start >= (time_t)ss_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void ss_reset(void)   { memset(ss_table, 0, sizeof(ss_table)); }
static void ss_cleanup(void) { memset(ss_table, 0, sizeof(ss_table)); }

detector_t sockstress_detector(void)
{
    detector_t d;
    d.name    = "sockstress";
    d.init    = ss_init;
    d.feed    = ss_feed;
    d.tick    = ss_tick;
    d.reset   = ss_reset;
    d.cleanup = ss_cleanup;
    return d;
}
