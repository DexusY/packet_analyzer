#include "memcached_amplification.h"

#include "../hash_utils.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * Memcached amplification detection: count large UDP responses from
 * port 11211 directed at the same victim (dst_ip) within a time window.
 *
 * Memcached's UDP interface responds to "stats" or "get" commands with
 * massive payloads (amplification factor up to 51,000x).  The victim sees
 * a flood of UDP responses from port 11211.
 *
 * Key   = dst_ip  (the victim receiving memcached responses)
 * Value = packet count + total byte count in current window
 */

#define MEMCACHED_PORT 11211
#define MA_TABLE_SIZE 4096
#define MA_TABLE_MASK (MA_TABLE_SIZE - 1)

/* Memcached amplification responses are typically very large. */
#define MA_MIN_PAYLOAD 100

typedef struct {
    uint32_t dst_ip;
    uint32_t pkt_count;
    uint64_t byte_count;
    time_t   window_start;
    int      occupied;
    int      alerted;
} ma_entry_t;

static detector_config_t ma_cfg;
static ma_entry_t        ma_table[MA_TABLE_SIZE];

static ma_entry_t *table_find_or_insert(uint32_t dst_ip)
{
    uint32_t idx = ip_hash(dst_ip) & MA_TABLE_MASK;

    for (uint32_t i = 0; i < MA_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & MA_TABLE_MASK;
        ma_entry_t *e = &ma_table[slot];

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
    if (!warned) { fprintf(stderr, "[memcached_amplification] hash table full, dropping entries\n"); warned = 1; }
    return NULL;
}

static int evaluate(const ma_entry_t *entry, alert_t *out)
{
    if (entry->pkt_count < ma_cfg.threshold) return 0;

    alert_level_t level;
    if (entry->pkt_count > ma_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->pkt_count > ma_cfg.threshold * 4) level = ALERT_HIGH;
    else                                                level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level  = level;
    out->module = "memcached_amplification";
    out->dst_ip = entry->dst_ip;
    out->src_ip = 0;

    snprintf(out->description, sizeof(out->description),
             "Memcached amplification detected: %u responses (>=%u bytes each), "
             "%lu total bytes in %us window (threshold=%u)",
             entry->pkt_count, MA_MIN_PAYLOAD,
             (unsigned long)entry->byte_count,
             ma_cfg.window_seconds, ma_cfg.threshold);

    return 1;
}

static int ma_init(const detector_config_t *cfg)
{
    ma_cfg = *cfg;
    memset(ma_table, 0, sizeof(ma_table));
    return 0;
}

static int ma_feed(const udp_segment_t *seg, alert_t *out)
{
    if (!ma_cfg.enabled) return 0;

    if (seg->src_port != MEMCACHED_PORT) return 0;
    if (seg->payload_len < MA_MIN_PAYLOAD) return 0;

    ma_entry_t *entry = table_find_or_insert(seg->dst_ip);
    if (!entry) return 0;

    time_t now = time(NULL);

    if (entry->window_start == 0)
        entry->window_start = now;

    if (now - entry->window_start >= (time_t)ma_cfg.window_seconds) {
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

static void ma_tick(void)
{
    time_t now = time(NULL);

    for (uint32_t i = 0; i < MA_TABLE_SIZE; i++) {
        ma_entry_t *e = &ma_table[i];
        if (!e->occupied) continue;
        if (now - e->window_start >= (time_t)ma_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void ma_reset(void)
{
    memset(ma_table, 0, sizeof(ma_table));
}

static void ma_cleanup(void)
{
    memset(ma_table, 0, sizeof(ma_table));
}

udp_detector_t memcached_amplification_detector(void)
{
    udp_detector_t d;
    d.name    = "memcached_amplification";
    d.init    = ma_init;
    d.feed    = ma_feed;
    d.tick    = ma_tick;
    d.reset   = ma_reset;
    d.cleanup = ma_cleanup;
    return d;
}
