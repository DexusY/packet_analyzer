#include "syn_flood.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/* Simple open-addressing hash table for per-endpoint counters. */

#define SF_TABLE_SIZE 4096
#define SF_TABLE_MASK (SF_TABLE_SIZE - 1)

typedef struct {
    uint32_t ip;
    uint16_t port;
} endpoint_key_t;

typedef struct {
    endpoint_key_t key;
    uint32_t syn_count;
    uint32_t synack_count;
    uint32_t ack_count;
    time_t   window_start;
    int      occupied;
    int      alerted;
} sf_entry_t;

static detector_config_t sf_cfg;
static sf_entry_t        sf_table[SF_TABLE_SIZE];

static uint32_t endpoint_hash(endpoint_key_t k)
{
    uint64_t v = ((uint64_t)k.ip << 16) | k.port;
    /* Simple hash mix */
    v = (v ^ (v >> 16)) * 0x45d9f3b;
    v = (v ^ (v >> 16)) * 0x45d9f3b;
    v =  v ^ (v >> 16);
    return (uint32_t)v;
}

static sf_entry_t *table_find_or_insert(endpoint_key_t key)
{
    uint32_t idx = endpoint_hash(key) & SF_TABLE_MASK;

    for (uint32_t i = 0; i < SF_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & SF_TABLE_MASK;
        sf_entry_t *e = &sf_table[slot];

        if (!e->occupied) {
            memset(e, 0, sizeof(*e));
            e->key = key;
            e->occupied = 1;
            return e;
        }

        if (e->key.ip == key.ip && e->key.port == key.port) {
            return e;
        }
    }

    static int warned;
    if (!warned) { fprintf(stderr, "[syn_flood] hash table full, dropping entries\n"); warned = 1; }
    return NULL;
}

/* Check thresholds for one endpoint.
   Alert when syn_count > threshold AND ack_count/syn_count < completion_ratio. */
static int evaluate(endpoint_key_t key, const sf_entry_t *entry, alert_t *out)
{
    if (entry->syn_count == 0) return 0;
    if (entry->syn_count < sf_cfg.threshold) return 0;

    float ratio = (float)entry->ack_count / (float)entry->syn_count;
    if (ratio >= sf_cfg.completion_ratio) return 0;

    alert_level_t level;
    if (entry->syn_count > sf_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->syn_count > sf_cfg.threshold * 4) level = ALERT_HIGH;
    else                                               level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level    = level;
    out->module   = "syn_flood";
    out->dst_ip   = key.ip;
    out->dst_port = key.port;
    out->src_ip   = 0;

    snprintf(out->description, sizeof(out->description),
             "SYN flood detected: %u SYN, %u SYN+ACK, %u ACK "
             "in %us window (completion ratio=%.3f, threshold=%.2f)",
             entry->syn_count, entry->synack_count, entry->ack_count,
             sf_cfg.window_seconds, ratio, sf_cfg.completion_ratio);

    return 1;
}

static int sf_init(const detector_config_t *cfg)
{
    sf_cfg = *cfg;
    memset(sf_table, 0, sizeof(sf_table));
    return 0;
}

/* We track SYN (connection attempt), SYN+ACK (server response),
   and pure ACK (handshake completion). */
static int sf_feed(const tcp_segment_t *seg, alert_t *out)
{
    if (!sf_cfg.enabled) return 0;

    int is_syn    = (seg->flags & TCP_SYN) && !(seg->flags & TCP_ACK);
    int is_synack = (seg->flags & TCP_SYN) &&  (seg->flags & TCP_ACK);
    int is_ack    = (seg->flags & TCP_ACK) && !(seg->flags & TCP_SYN)
                 && !(seg->flags & TCP_RST) && !(seg->flags & TCP_FIN);

    if (!is_syn && !is_synack && !is_ack) return 0;

    /* For SYN+ACK the source is the server being targeted. */
    endpoint_key_t key;
    if (is_synack) {
        key.ip   = seg->src_ip;
        key.port = seg->src_port;
    } else {
        key.ip   = seg->dst_ip;
        key.port = seg->dst_port;
    }

    sf_entry_t *entry = table_find_or_insert(key);
    if (!entry) return 0;

    time_t now = time(NULL);

    if (entry->window_start == 0) {
        entry->window_start = now;
    }

    /* Window expired — reset and start fresh. */
    if (now - entry->window_start >= (time_t)sf_cfg.window_seconds) {
        endpoint_key_t saved_key = entry->key;
        memset(entry, 0, sizeof(*entry));
        entry->key          = saved_key;
        entry->occupied     = 1;
        entry->window_start = now;
    }

    if (is_syn)    entry->syn_count++;
    if (is_synack) entry->synack_count++;
    if (is_ack)    entry->ack_count++;

    int fired = evaluate(key, entry, out);
    if (fired && !entry->alerted) { entry->alerted = 1; return 1; }
    return 0;
}

static void sf_tick(void)
{
    time_t now = time(NULL);

    for (uint32_t i = 0; i < SF_TABLE_SIZE; i++) {
        sf_entry_t *e = &sf_table[i];
        if (!e->occupied) continue;

        if (now - e->window_start >= (time_t)sf_cfg.window_seconds * 2) {
            e->occupied = 0;
        }
    }
}

static void sf_reset(void)
{
    memset(sf_table, 0, sizeof(sf_table));
}

static void sf_cleanup(void)
{
    memset(sf_table, 0, sizeof(sf_table));
}

detector_t syn_flood_detector(void)
{
    detector_t d;
    d.name    = "syn_flood";
    d.init    = sf_init;
    d.feed    = sf_feed;
    d.tick    = sf_tick;
    d.reset   = sf_reset;
    d.cleanup = sf_cleanup;
    return d;
}
