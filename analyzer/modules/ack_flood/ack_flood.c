#include "ack_flood.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * ACK flood detection.
 *
 * The attacker sends a high volume of bare ACK packets to a target host
 * (typically a single port or a small set of ports).  Unlike an ACK *scan*
 * which probes many different ports, an ACK *flood* hammers the target with
 * sheer packet volume to exhaust resources or saturate bandwidth.
 *
 * Detection: count bare ACK packets arriving at a single destination
 * endpoint (IP + port) within a time window.  Alert when the count exceeds
 * the threshold.
 *
 * Key = destination IP + destination port (the service being flooded).
 */

#define AF_TABLE_SIZE 4096
#define AF_TABLE_MASK (AF_TABLE_SIZE - 1)

typedef struct {
    uint32_t dst_ip;
    uint16_t dst_port;
    uint32_t src_ip;
    uint32_t ack_count;
    time_t   window_start;
    int      occupied;
    int      alerted;
} af_entry_t;

static detector_config_t af_cfg;
static af_entry_t        af_table[AF_TABLE_SIZE];

static uint32_t endpoint_hash(uint32_t ip, uint16_t port)
{
    uint64_t v = ((uint64_t)ip << 16) | port;
    v = (v ^ (v >> 16)) * 0x45d9f3b;
    v = (v ^ (v >> 16)) * 0x45d9f3b;
    v =  v ^ (v >> 16);
    return (uint32_t)v;
}

static af_entry_t *table_find_or_insert(uint32_t dst_ip, uint16_t dst_port)
{
    uint32_t idx = endpoint_hash(dst_ip, dst_port) & AF_TABLE_MASK;

    for (uint32_t i = 0; i < AF_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & AF_TABLE_MASK;
        af_entry_t *e = &af_table[slot];

        if (!e->occupied) {
            memset(e, 0, sizeof(*e));
            e->dst_ip   = dst_ip;
            e->dst_port = dst_port;
            e->occupied = 1;
            return e;
        }
        if (e->dst_ip == dst_ip && e->dst_port == dst_port) return e;
    }
    static int warned;
    if (!warned) { fprintf(stderr, "[ack_flood] hash table full, dropping entries\n"); warned = 1; }
    return NULL;
}

static int evaluate(const af_entry_t *entry, alert_t *out)
{
    if (entry->ack_count < af_cfg.threshold) return 0;

    alert_level_t level;
    if (entry->ack_count > af_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->ack_count > af_cfg.threshold * 4) level = ALERT_HIGH;
    else                                               level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level    = level;
    out->module   = "ack_flood";
    out->src_ip   = entry->src_ip;
    out->dst_ip   = entry->dst_ip;
    out->dst_port = entry->dst_port;

    snprintf(out->description, sizeof(out->description),
             "ACK flood detected: %u ACK packets to endpoint "
             "in %us window (threshold=%u)",
             entry->ack_count,
             af_cfg.window_seconds, af_cfg.threshold);
    return 1;
}

static int af_init(const detector_config_t *cfg)
{
    af_cfg = *cfg;
    memset(af_table, 0, sizeof(af_table));
    return 0;
}

static int af_feed(const tcp_segment_t *seg, alert_t *out)
{
    if (!af_cfg.enabled) return 0;

    /* Bare ACK: only ACK set, no SYN/FIN/RST/PSH/URG. */
    if (seg->flags != TCP_ACK) return 0;

    af_entry_t *entry = table_find_or_insert(seg->dst_ip, seg->dst_port);
    if (!entry) return 0;

    time_t now = time(NULL);
    if (entry->window_start == 0) entry->window_start = now;

    if (now - entry->window_start >= (time_t)af_cfg.window_seconds) {
        uint32_t saved_ip   = entry->dst_ip;
        uint16_t saved_port = entry->dst_port;
        memset(entry, 0, sizeof(*entry));
        entry->dst_ip       = saved_ip;
        entry->dst_port     = saved_port;
        entry->occupied     = 1;
        entry->window_start = now;
    }

    if (entry->ack_count == 0) entry->src_ip = seg->src_ip;
    entry->ack_count++;

    int fired = evaluate(entry, out);
    if (fired && !entry->alerted) { entry->alerted = 1; return 1; }
    return 0;
}

static void af_tick(void)
{
    time_t now = time(NULL);
    for (uint32_t i = 0; i < AF_TABLE_SIZE; i++) {
        af_entry_t *e = &af_table[i];
        if (e->occupied && now - e->window_start >= (time_t)af_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void af_reset(void)   { memset(af_table, 0, sizeof(af_table)); }
static void af_cleanup(void) { memset(af_table, 0, sizeof(af_table)); }

detector_t ack_flood_detector(void)
{
    detector_t d;
    d.name    = "ack_flood";
    d.init    = af_init;
    d.feed    = af_feed;
    d.tick    = af_tick;
    d.reset   = af_reset;
    d.cleanup = af_cleanup;
    return d;
}
