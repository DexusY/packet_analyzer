#include "udp_flood.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * UDP flood detection: count UDP packets arriving at the same
 * dst_ip:dst_port endpoint within a time window.  If the volume
 * exceeds the configured threshold, raise an alert.
 *
 * Key   = dst_ip:dst_port (the victim endpoint)
 * Value = packet count in current window
 */

#define UF_TABLE_SIZE 4096
#define UF_TABLE_MASK (UF_TABLE_SIZE - 1)
#define UF_MAX_SRCS   16   /* unique source IPs tracked per dst endpoint */

typedef struct {
    uint32_t ip;
    uint16_t port;
} uf_key_t;

typedef struct {
    uf_key_t key;
    uint32_t pkt_count;
    uint64_t byte_count;
    uint32_t src_ips[UF_MAX_SRCS];
    uint8_t  src_ip_count;
    time_t   window_start;
    int      occupied;
    int      alerted;
} uf_entry_t;

static detector_config_t uf_cfg;
static uf_entry_t        uf_table[UF_TABLE_SIZE];

static uint32_t uf_hash(uf_key_t k)
{
    uint64_t v = ((uint64_t)k.ip << 16) | k.port;
    v = (v ^ (v >> 16)) * 0x45d9f3b;
    v = (v ^ (v >> 16)) * 0x45d9f3b;
    v =  v ^ (v >> 16);
    return (uint32_t)v;
}

static uf_entry_t *table_find_or_insert(uf_key_t key)
{
    uint32_t idx = uf_hash(key) & UF_TABLE_MASK;

    for (uint32_t i = 0; i < UF_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & UF_TABLE_MASK;
        uf_entry_t *e = &uf_table[slot];

        if (!e->occupied) {
            memset(e, 0, sizeof(*e));
            e->key = key;
            e->occupied = 1;
            return e;
        }

        if (e->key.ip == key.ip && e->key.port == key.port)
            return e;
    }

    static int warned;
    if (!warned) { fprintf(stderr, "[udp_flood] hash table full, dropping entries\n"); warned = 1; }
    return NULL;
}

static int evaluate(uf_key_t key, const uf_entry_t *entry, alert_t *out)
{
    if (entry->pkt_count < uf_cfg.threshold) return 0;

    /*
     * Suppress single-source traffic below 5× threshold.
     * Legitimate UDP streams (QUIC/video) arrive from 1–2 servers.
     * Real floods involve many sources (botnet/spoofed) or extreme rates.
     */
    if (entry->src_ip_count < 2 &&
        entry->pkt_count < uf_cfg.threshold * 5) return 0;

    alert_level_t level;
    if (entry->pkt_count > uf_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->pkt_count > uf_cfg.threshold * 4) level = ALERT_HIGH;
    else                                                level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level    = level;
    out->module   = "udp_flood";
    out->dst_ip   = key.ip;
    out->dst_port = key.port;
    /* single known source reported; 0 when multiple/spoofed sources */
    out->src_ip   = (entry->src_ip_count == 1) ? entry->src_ips[0] : 0;

    snprintf(out->description, sizeof(out->description),
             "UDP flood detected: %u packets, %lu bytes "
             "in %us window (threshold=%u, sources=%u)",
             entry->pkt_count, (unsigned long)entry->byte_count,
             uf_cfg.window_seconds, uf_cfg.threshold,
             entry->src_ip_count);

    return 1;
}

static int uf_init(const detector_config_t *cfg)
{
    uf_cfg = *cfg;
    memset(uf_table, 0, sizeof(uf_table));
    return 0;
}

static int uf_feed(const udp_segment_t *seg, alert_t *out)
{
    if (!uf_cfg.enabled) return 0;

    uf_key_t key;
    key.ip   = seg->dst_ip;
    key.port = seg->dst_port;

    uf_entry_t *entry = table_find_or_insert(key);
    if (!entry) return 0;

    time_t now = time(NULL);

    if (entry->window_start == 0)
        entry->window_start = now;

    if (now - entry->window_start >= (time_t)uf_cfg.window_seconds) {
        uf_key_t saved_key = entry->key;
        memset(entry, 0, sizeof(*entry));
        entry->key          = saved_key;
        entry->occupied     = 1;
        entry->window_start = now;
    }

    entry->pkt_count++;
    entry->byte_count += seg->payload_len;

    /* track unique source IPs (capped at UF_MAX_SRCS) */
    if (entry->src_ip_count < UF_MAX_SRCS) {
        int found = 0;
        for (uint8_t i = 0; i < entry->src_ip_count; i++) {
            if (entry->src_ips[i] == seg->src_ip) { found = 1; break; }
        }
        if (!found)
            entry->src_ips[entry->src_ip_count++] = seg->src_ip;
    }

    int fired = evaluate(key, entry, out);
    if (fired && !entry->alerted) { entry->alerted = 1; return 1; }
    return 0;
}

static void uf_tick(void)
{
    time_t now = time(NULL);

    for (uint32_t i = 0; i < UF_TABLE_SIZE; i++) {
        uf_entry_t *e = &uf_table[i];
        if (!e->occupied) continue;
        if (now - e->window_start >= (time_t)uf_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void uf_reset(void)
{
    memset(uf_table, 0, sizeof(uf_table));
}

static void uf_cleanup(void)
{
    memset(uf_table, 0, sizeof(uf_table));
}

udp_detector_t udp_flood_detector(void)
{
    udp_detector_t d;
    d.name    = "udp_flood";
    d.init    = uf_init;
    d.feed    = uf_feed;
    d.tick    = uf_tick;
    d.reset   = uf_reset;
    d.cleanup = uf_cleanup;
    return d;
}
