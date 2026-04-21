#include "synack_flood.h"

#include "../hash_utils.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * SYN-ACK flood detection (reflection attack).
 *
 * An attacker spoofs the victim's IP as the source in SYN packets sent to
 * many open servers.  Each server replies with SYN+ACK to the victim.  The
 * victim is flooded with unsolicited SYN+ACK packets it never asked for.
 *
 * Detection: count SYN+ACK packets arriving at a single destination IP
 * within a time window.  A legitimate host rarely receives a burst of
 * SYN+ACKs without having sent corresponding SYNs.  Alert when the count
 * exceeds the threshold.
 *
 * Key = destination IP (the victim receiving the reflected flood).
 */

#define SAF_TABLE_SIZE 4096
#define SAF_TABLE_MASK (SAF_TABLE_SIZE - 1)

typedef struct {
    uint32_t dst_ip;
    uint32_t synack_count;
    time_t   window_start;
    int      occupied;
    int      alerted;
} saf_entry_t;

static detector_config_t saf_cfg;
static saf_entry_t       saf_table[SAF_TABLE_SIZE];

static saf_entry_t *table_find_or_insert(uint32_t dst_ip)
{
    uint32_t idx = ip_hash(dst_ip) & SAF_TABLE_MASK;

    for (uint32_t i = 0; i < SAF_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & SAF_TABLE_MASK;
        saf_entry_t *e = &saf_table[slot];

        if (!e->occupied) {
            memset(e, 0, sizeof(*e));
            e->dst_ip   = dst_ip;
            e->occupied = 1;
            return e;
        }
        if (e->dst_ip == dst_ip) return e;
    }
    static int warned;
    if (!warned) { fprintf(stderr, "[synack_flood] hash table full, dropping entries\n"); warned = 1; }
    return NULL;
}

static int evaluate(const saf_entry_t *entry, alert_t *out)
{
    if (entry->synack_count < saf_cfg.threshold) return 0;

    alert_level_t level;
    if (entry->synack_count > saf_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->synack_count > saf_cfg.threshold * 4) level = ALERT_HIGH;
    else                                                   level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level  = level;
    out->module = "synack_flood";
    out->dst_ip = entry->dst_ip;

    snprintf(out->description, sizeof(out->description),
             "SYN-ACK flood detected: %u SYN+ACK packets to victim "
             "in %us window (threshold=%u)",
             entry->synack_count,
             saf_cfg.window_seconds, saf_cfg.threshold);
    return 1;
}

static int saf_init(const detector_config_t *cfg)
{
    saf_cfg = *cfg;
    memset(saf_table, 0, sizeof(saf_table));
    return 0;
}

static int saf_feed(const tcp_segment_t *seg, alert_t *out)
{
    if (!saf_cfg.enabled) return 0;

    /* Only SYN+ACK packets (the reflected response). */
    int is_synack = (seg->flags & TCP_SYN) && (seg->flags & TCP_ACK);
    if (!is_synack) return 0;

    /* Key on the destination — the host being flooded. */
    saf_entry_t *entry = table_find_or_insert(seg->dst_ip);
    if (!entry) return 0;

    time_t now = time(NULL);
    if (entry->window_start == 0) entry->window_start = now;

    if (now - entry->window_start >= (time_t)saf_cfg.window_seconds) {
        uint32_t saved_ip = entry->dst_ip;
        memset(entry, 0, sizeof(*entry));
        entry->dst_ip       = saved_ip;
        entry->occupied     = 1;
        entry->window_start = now;
    }

    entry->synack_count++;

    int fired = evaluate(entry, out);
    if (fired && !entry->alerted) { entry->alerted = 1; return 1; }
    return 0;
}

static void saf_tick(void)
{
    time_t now = time(NULL);
    for (uint32_t i = 0; i < SAF_TABLE_SIZE; i++) {
        saf_entry_t *e = &saf_table[i];
        if (e->occupied && now - e->window_start >= (time_t)saf_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void saf_reset(void)   { memset(saf_table, 0, sizeof(saf_table)); }
static void saf_cleanup(void) { memset(saf_table, 0, sizeof(saf_table)); }

detector_t synack_flood_detector(void)
{
    detector_t d;
    d.name    = "synack_flood";
    d.init    = saf_init;
    d.feed    = saf_feed;
    d.tick    = saf_tick;
    d.reset   = saf_reset;
    d.cleanup = saf_cleanup;
    return d;
}
