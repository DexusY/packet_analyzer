#include "udp_port_scan.h"

#include "../hash_utils.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * UDP port scan detection: track unique destination ports that each
 * source IP sends UDP packets to within a sliding time window.
 * If the count exceeds the configured threshold, raise an alert.
 *
 * Key   = source IP
 * Value = bitset of destination ports seen + packet counter
 */

#define UPS_TABLE_SIZE  256
#define UPS_TABLE_MASK  (UPS_TABLE_SIZE - 1)
#define PORT_SET_BYTES  8192   /* 65536 bits = one bit per port */

typedef struct {
    uint32_t src_ip;
    uint8_t  port_set[PORT_SET_BYTES];
    uint32_t unique_ports;
    uint32_t pkt_count;
    time_t   window_start;
    int      occupied;
    int      alerted;
} ups_entry_t;

static detector_config_t ups_cfg;
static ups_entry_t       ups_table[UPS_TABLE_SIZE];

static ups_entry_t *table_find_or_insert(uint32_t src_ip)
{
    uint32_t idx = ip_hash(src_ip) & UPS_TABLE_MASK;

    for (uint32_t i = 0; i < UPS_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & UPS_TABLE_MASK;
        ups_entry_t *e = &ups_table[slot];

        if (!e->occupied) {
            memset(e, 0, sizeof(*e));
            e->src_ip   = src_ip;
            e->occupied = 1;
            return e;
        }

        if (e->src_ip == src_ip)
            return e;
    }

    static int warned;
    if (!warned) { fprintf(stderr, "[udp_port_scan] hash table full, dropping entries\n"); warned = 1; }
    return NULL;
}

static int evaluate(const ups_entry_t *entry, alert_t *out)
{
    if (entry->unique_ports < ups_cfg.threshold) return 0;

    alert_level_t level;
    if (entry->unique_ports > ups_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->unique_ports > ups_cfg.threshold * 4) level = ALERT_HIGH;
    else                                                    level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level  = level;
    out->module = "udp_port_scan";
    out->src_ip = entry->src_ip;

    snprintf(out->description, sizeof(out->description),
             "UDP port scan detected: %u unique ports probed, %u packets "
             "in %us window (threshold=%u)",
             entry->unique_ports, entry->pkt_count,
             ups_cfg.window_seconds, ups_cfg.threshold);

    return 1;
}

static int ups_init(const detector_config_t *cfg)
{
    ups_cfg = *cfg;
    memset(ups_table, 0, sizeof(ups_table));
    return 0;
}

static int ups_feed(const udp_segment_t *seg, alert_t *out)
{
    if (!ups_cfg.enabled) return 0;

    ups_entry_t *entry = table_find_or_insert(seg->src_ip);
    if (!entry) return 0;

    time_t now = time(NULL);

    if (entry->window_start == 0)
        entry->window_start = now;

    if (now - entry->window_start >= (time_t)ups_cfg.window_seconds) {
        uint32_t saved_ip = entry->src_ip;
        memset(entry, 0, sizeof(*entry));
        entry->src_ip       = saved_ip;
        entry->occupied     = 1;
        entry->window_start = now;
    }

    entry->pkt_count++;
    /*
     * Only count probes at well-known service ports (< 1024).
     * QUIC/HTTP3 servers respond to client ephemeral ports (>= 32768),
     * which would otherwise look like a port scan of our machine.
     */
    if (seg->dst_port < 1024)
        port_set_add(entry->port_set, seg->dst_port, &entry->unique_ports);

    int fired = evaluate(entry, out);
    if (fired && !entry->alerted) { entry->alerted = 1; return 1; }
    return 0;
}

static void ups_tick(void)
{
    time_t now = time(NULL);

    for (uint32_t i = 0; i < UPS_TABLE_SIZE; i++) {
        ups_entry_t *e = &ups_table[i];
        if (!e->occupied) continue;
        if (now - e->window_start >= (time_t)ups_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void ups_reset(void)
{
    memset(ups_table, 0, sizeof(ups_table));
}

static void ups_cleanup(void)
{
    memset(ups_table, 0, sizeof(ups_table));
}

udp_detector_t udp_port_scan_detector(void)
{
    udp_detector_t d;
    d.name    = "udp_port_scan";
    d.init    = ups_init;
    d.feed    = ups_feed;
    d.tick    = ups_tick;
    d.reset   = ups_reset;
    d.cleanup = ups_cleanup;
    return d;
}
