#include "dns_amplification.h"

#include "../hash_utils.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * DNS amplification detection: count large UDP responses from port 53
 * directed at the same victim (dst_ip) within a time window.
 *
 * In a DNS amplification attack the attacker spoofs the victim's IP as the
 * source in small queries to open resolvers; each resolver replies with a
 * much larger response (amplification factor 28-54x).  The victim sees a
 * flood of unsolicited DNS responses from many different source IPs, all
 * from src_port 53.
 *
 * Key   = dst_ip  (the victim receiving DNS responses)
 * Value = packet count + total byte count in current window
 */

#define DNS_PORT 53
#define DA_TABLE_SIZE 4096
#define DA_TABLE_MASK (DA_TABLE_SIZE - 1)

/* Responses below this size are unlikely to be amplification payloads. */
#define DA_MIN_PAYLOAD 64

typedef struct {
    uint32_t dst_ip;
    uint32_t pkt_count;
    uint64_t byte_count;
    time_t   window_start;
    int      occupied;
    int      alerted;
} da_entry_t;

static detector_config_t da_cfg;
static da_entry_t        da_table[DA_TABLE_SIZE];

static da_entry_t *table_find_or_insert(uint32_t dst_ip)
{
    uint32_t idx = ip_hash(dst_ip) & DA_TABLE_MASK;

    for (uint32_t i = 0; i < DA_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & DA_TABLE_MASK;
        da_entry_t *e = &da_table[slot];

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
    if (!warned) { fprintf(stderr, "[dns_amplification] hash table full, dropping entries\n"); warned = 1; }
    return NULL;
}

static int evaluate(const da_entry_t *entry, alert_t *out)
{
    if (entry->pkt_count < da_cfg.threshold) return 0;

    alert_level_t level;
    if (entry->pkt_count > da_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->pkt_count > da_cfg.threshold * 4) level = ALERT_HIGH;
    else                                                level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level  = level;
    out->module = "dns_amplification";
    out->dst_ip = entry->dst_ip;
    out->src_ip = 0;

    snprintf(out->description, sizeof(out->description),
             "DNS amplification detected: %u responses (>=%u bytes each), "
             "%lu total bytes in %us window (threshold=%u)",
             entry->pkt_count, DA_MIN_PAYLOAD,
             (unsigned long)entry->byte_count,
             da_cfg.window_seconds, da_cfg.threshold);

    return 1;
}

static int da_init(const detector_config_t *cfg)
{
    da_cfg = *cfg;
    memset(da_table, 0, sizeof(da_table));
    return 0;
}

static int da_feed(const udp_segment_t *seg, alert_t *out)
{
    if (!da_cfg.enabled) return 0;

    /* Only match DNS responses: src_port == 53 with a sizable payload. */
    if (seg->src_port != DNS_PORT) return 0;
    if (seg->payload_len < DA_MIN_PAYLOAD) return 0;

    da_entry_t *entry = table_find_or_insert(seg->dst_ip);
    if (!entry) return 0;

    time_t now = time(NULL);

    if (entry->window_start == 0)
        entry->window_start = now;

    if (now - entry->window_start >= (time_t)da_cfg.window_seconds) {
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

static void da_tick(void)
{
    time_t now = time(NULL);

    for (uint32_t i = 0; i < DA_TABLE_SIZE; i++) {
        da_entry_t *e = &da_table[i];
        if (!e->occupied) continue;
        if (now - e->window_start >= (time_t)da_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void da_reset(void)
{
    memset(da_table, 0, sizeof(da_table));
}

static void da_cleanup(void)
{
    memset(da_table, 0, sizeof(da_table));
}

udp_detector_t dns_amplification_detector(void)
{
    udp_detector_t d;
    d.name    = "dns_amplification";
    d.init    = da_init;
    d.feed    = da_feed;
    d.tick    = da_tick;
    d.reset   = da_reset;
    d.cleanup = da_cleanup;
    return d;
}
