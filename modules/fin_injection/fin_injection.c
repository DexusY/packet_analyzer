#include "fin_injection.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * FIN injection detection.
 *
 * An attacker forges TCP FIN (or FIN+ACK) packets to force-close
 * established connections between two hosts.  Unlike a FIN *scan*
 * (bare FIN to many different ports), FIN injection targets the
 * *same* connection repeatedly.
 *
 * A legitimate FIN is a single packet per graceful connection close.
 * Multiple FIN packets for the same flow in a short window is abnormal.
 *
 * Key = (src_ip, dst_ip, dst_port).
 * Count FIN packets per flow; alert when count exceeds threshold.
 *
 * We match any packet with FIN set (FIN, FIN+ACK, FIN+PSH+ACK, etc.)
 * but exclude packets that also have SYN or RST, which are handled by
 * other detectors.
 */

#define FI_TABLE_SIZE 4096
#define FI_TABLE_MASK (FI_TABLE_SIZE - 1)

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t dst_port;
    uint32_t fin_count;
    time_t   window_start;
    int      occupied;
} fi_entry_t;

static detector_config_t fi_cfg;
static fi_entry_t        fi_table[FI_TABLE_SIZE];

static uint32_t flow_hash(uint32_t src, uint32_t dst, uint16_t port)
{
    uint64_t v = ((uint64_t)src * 2654435761ULL) ^
                 ((uint64_t)dst * 40499ULL) ^
                 ((uint64_t)port * 65537ULL);
    v = (v ^ (v >> 16)) * 0x45d9f3b;
    v =  v ^ (v >> 16);
    return (uint32_t)v;
}

static fi_entry_t *table_find_or_insert(uint32_t src, uint32_t dst, uint16_t port)
{
    uint32_t idx = flow_hash(src, dst, port) & FI_TABLE_MASK;

    for (uint32_t i = 0; i < FI_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & FI_TABLE_MASK;
        fi_entry_t *e = &fi_table[slot];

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

static int evaluate(const fi_entry_t *entry, alert_t *out)
{
    if (entry->fin_count < fi_cfg.threshold) return 0;

    alert_level_t level;
    if (entry->fin_count > fi_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->fin_count > fi_cfg.threshold * 4) level = ALERT_HIGH;
    else                                               level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level    = level;
    out->module   = "fin_injection";
    out->src_ip   = entry->src_ip;
    out->dst_ip   = entry->dst_ip;
    out->dst_port = entry->dst_port;

    snprintf(out->description, sizeof(out->description),
             "FIN injection detected: %u FIN packets for same connection "
             "in %us window (threshold=%u)",
             entry->fin_count,
             fi_cfg.window_seconds, fi_cfg.threshold);
    return 1;
}

static int fi_init(const detector_config_t *cfg)
{
    fi_cfg = *cfg;
    memset(fi_table, 0, sizeof(fi_table));
    return 0;
}

static int fi_feed(const tcp_segment_t *seg, alert_t *out)
{
    if (!fi_cfg.enabled) return 0;

    /* FIN set, but not SYN or RST (those are other attack types). */
    if (!(seg->flags & TCP_FIN)) return 0;
    if (seg->flags & (TCP_SYN | TCP_RST)) return 0;

    fi_entry_t *entry = table_find_or_insert(seg->src_ip, seg->dst_ip, seg->dst_port);
    if (!entry) return 0;

    time_t now = time(NULL);
    if (entry->window_start == 0) entry->window_start = now;

    if (now - entry->window_start >= (time_t)fi_cfg.window_seconds) {
        uint32_t s_src  = entry->src_ip;
        uint32_t s_dst  = entry->dst_ip;
        uint16_t s_port = entry->dst_port;
        memset(entry, 0, sizeof(*entry));
        entry->src_ip       = s_src;
        entry->dst_ip       = s_dst;
        entry->dst_port     = s_port;
        entry->occupied     = 1;
        entry->window_start = now;
    }

    entry->fin_count++;

    return evaluate(entry, out);
}

static void fi_tick(void)
{
    time_t now = time(NULL);
    for (uint32_t i = 0; i < FI_TABLE_SIZE; i++) {
        fi_entry_t *e = &fi_table[i];
        if (e->occupied && now - e->window_start >= (time_t)fi_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void fi_reset(void)   { memset(fi_table, 0, sizeof(fi_table)); }
static void fi_cleanup(void) { memset(fi_table, 0, sizeof(fi_table)); }

detector_t fin_injection_detector(void)
{
    detector_t d;
    d.name    = "fin_injection";
    d.init    = fi_init;
    d.feed    = fi_feed;
    d.tick    = fi_tick;
    d.reset   = fi_reset;
    d.cleanup = fi_cleanup;
    return d;
}
