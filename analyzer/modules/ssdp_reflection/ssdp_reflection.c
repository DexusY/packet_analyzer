#include "ssdp_reflection.h"

#include "../hash_utils.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * SSDP reflection detection: count UDP responses from port 1900 (SSDP)
 * directed at the same victim (dst_ip) within a time window.
 *
 * Attackers spoof the victim's IP and send M-SEARCH requests to UPnP
 * devices.  Each device replies with a large XML description (amplification
 * factor ~30x).  The victim sees a flood of SSDP responses from port 1900.
 *
 * Key   = dst_ip  (the victim receiving SSDP responses)
 * Value = packet count + total byte count in current window
 */

#define SSDP_PORT 1900
#define SR_TABLE_SIZE 4096
#define SR_TABLE_MASK (SR_TABLE_SIZE - 1)

/* SSDP responses typically carry 200+ bytes of XML. */
#define SR_MIN_PAYLOAD 100

typedef struct {
    uint32_t dst_ip;
    uint32_t pkt_count;
    uint64_t byte_count;
    time_t   window_start;
    int      occupied;
    int      alerted;
} sr_entry_t;

static detector_config_t sr_cfg;
static sr_entry_t        sr_table[SR_TABLE_SIZE];

static sr_entry_t *table_find_or_insert(uint32_t dst_ip)
{
    uint32_t idx = ip_hash(dst_ip) & SR_TABLE_MASK;

    for (uint32_t i = 0; i < SR_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & SR_TABLE_MASK;
        sr_entry_t *e = &sr_table[slot];

        if (!e->occupied) {
            memset(e, 0, sizeof(*e));
            e->dst_ip   = dst_ip;
            e->occupied = 1;
            return e;
        }

        if (e->dst_ip == dst_ip)
            return e;
    }

    static int warned;
    if (!warned) { fprintf(stderr, "[ssdp_reflection] hash table full, dropping entries\n"); warned = 1; }
    return NULL;
}

static int evaluate(const sr_entry_t *entry, alert_t *out)
{
    if (entry->pkt_count < sr_cfg.threshold) return 0;

    alert_level_t level;
    if (entry->pkt_count > sr_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->pkt_count > sr_cfg.threshold * 4) level = ALERT_HIGH;
    else                                                level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level  = level;
    out->module = "ssdp_reflection";
    out->dst_ip = entry->dst_ip;
    out->src_ip = 0;

    snprintf(out->description, sizeof(out->description),
             "SSDP reflection detected: %u responses (>=%u bytes each), "
             "%lu total bytes in %us window (threshold=%u)",
             entry->pkt_count, SR_MIN_PAYLOAD,
             (unsigned long)entry->byte_count,
             sr_cfg.window_seconds, sr_cfg.threshold);

    return 1;
}

static int sr_init(const detector_config_t *cfg)
{
    sr_cfg = *cfg;
    memset(sr_table, 0, sizeof(sr_table));
    return 0;
}

static int sr_feed(const udp_segment_t *seg, alert_t *out)
{
    if (!sr_cfg.enabled) return 0;

    if (seg->src_port != SSDP_PORT) return 0;
    if (seg->payload_len < SR_MIN_PAYLOAD) return 0;

    sr_entry_t *entry = table_find_or_insert(seg->dst_ip);
    if (!entry) return 0;

    time_t now = time(NULL);

    if (entry->window_start == 0)
        entry->window_start = now;

    if (now - entry->window_start >= (time_t)sr_cfg.window_seconds) {
        uint32_t saved_ip = entry->dst_ip;
        memset(entry, 0, sizeof(*entry));
        entry->dst_ip       = saved_ip;
        entry->occupied     = 1;
        entry->window_start = now;
    }

    entry->pkt_count++;
    entry->byte_count += seg->payload_len;

    int fired = evaluate(entry, out);
    if (fired && !entry->alerted) { entry->alerted = 1; return 1; }
    return 0;
}

static void sr_tick(void)
{
    time_t now = time(NULL);

    for (uint32_t i = 0; i < SR_TABLE_SIZE; i++) {
        sr_entry_t *e = &sr_table[i];
        if (!e->occupied) continue;
        if (now - e->window_start >= (time_t)sr_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void sr_reset(void)
{
    memset(sr_table, 0, sizeof(sr_table));
}

static void sr_cleanup(void)
{
    memset(sr_table, 0, sizeof(sr_table));
}

udp_detector_t ssdp_reflection_detector(void)
{
    udp_detector_t d;
    d.name    = "ssdp_reflection";
    d.init    = sr_init;
    d.feed    = sr_feed;
    d.tick    = sr_tick;
    d.reset   = sr_reset;
    d.cleanup = sr_cleanup;
    return d;
}
