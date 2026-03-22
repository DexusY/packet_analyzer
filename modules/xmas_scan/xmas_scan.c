#include "xmas_scan.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * XMAS scan detection: a source IP sends TCP packets with FIN+PSH+URG flags
 * set (the "Christmas tree" packet) to many destination ports.  Like FIN scan,
 * open ports silently drop the packet while closed ports reply with RST.
 *
 * Detection: count unique dst ports per src IP that receive a FIN+PSH+URG
 * packet within a time window.  Alert when the count exceeds the threshold.
 */

#define XS_TABLE_SIZE  256
#define XS_TABLE_MASK  (XS_TABLE_SIZE - 1)
#define PORT_SET_BYTES 8192

#define XMAS_FLAGS (TCP_FIN | TCP_PSH | TCP_URG)

typedef struct {
    uint32_t src_ip;
    uint8_t  port_set[PORT_SET_BYTES];
    uint32_t unique_ports;
    uint32_t pkt_count;
    time_t   window_start;
    int      occupied;
} xs_entry_t;

static detector_config_t xs_cfg;
static xs_entry_t        xs_table[XS_TABLE_SIZE];

static uint32_t ip_hash(uint32_t ip)
{
    ip = ((ip >> 16) ^ ip) * 0x45d9f3b;
    ip = ((ip >> 16) ^ ip) * 0x45d9f3b;
    ip =  (ip >> 16) ^ ip;
    return ip;
}

static void port_set_add(uint8_t *set, uint16_t port, uint32_t *unique)
{
    uint32_t byte_idx = port / 8;
    uint8_t  bit_mask = (uint8_t)(1u << (port % 8));

    if (!(set[byte_idx] & bit_mask)) {
        set[byte_idx] |= bit_mask;
        (*unique)++;
    }
}

static xs_entry_t *table_find_or_insert(uint32_t src_ip)
{
    uint32_t idx = ip_hash(src_ip) & XS_TABLE_MASK;

    for (uint32_t i = 0; i < XS_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & XS_TABLE_MASK;
        xs_entry_t *e = &xs_table[slot];

        if (!e->occupied) {
            memset(e, 0, sizeof(*e));
            e->src_ip   = src_ip;
            e->occupied = 1;
            return e;
        }
        if (e->src_ip == src_ip) return e;
    }
    return NULL;
}

static int evaluate(const xs_entry_t *entry, alert_t *out)
{
    if (entry->unique_ports < xs_cfg.threshold) return 0;

    alert_level_t level;
    if (entry->unique_ports > xs_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->unique_ports > xs_cfg.threshold * 4) level = ALERT_HIGH;
    else                                                  level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level  = level;
    out->module = "xmas_scan";
    out->src_ip = entry->src_ip;

    snprintf(out->description, sizeof(out->description),
             "XMAS scan detected: %u unique ports probed, %u packets "
             "in %us window (threshold=%u)",
             entry->unique_ports, entry->pkt_count,
             xs_cfg.window_seconds, xs_cfg.threshold);
    return 1;
}

static int xs_init(const detector_config_t *cfg)
{
    xs_cfg = *cfg;
    memset(xs_table, 0, sizeof(xs_table));
    return 0;
}

static int xs_feed(const tcp_segment_t *seg, alert_t *out)
{
    if (!xs_cfg.enabled) return 0;

    /* XMAS packet: FIN+PSH+URG all set, no SYN/ACK/RST. */
    if ((seg->flags & (XMAS_FLAGS | TCP_SYN | TCP_ACK | TCP_RST)) != XMAS_FLAGS)
        return 0;

    xs_entry_t *entry = table_find_or_insert(seg->src_ip);
    if (!entry) return 0;

    time_t now = time(NULL);
    if (entry->window_start == 0) entry->window_start = now;

    if (now - entry->window_start >= (time_t)xs_cfg.window_seconds) {
        uint32_t saved_ip = entry->src_ip;
        memset(entry, 0, sizeof(*entry));
        entry->src_ip       = saved_ip;
        entry->occupied     = 1;
        entry->window_start = now;
    }

    entry->pkt_count++;
    port_set_add(entry->port_set, seg->dst_port, &entry->unique_ports);

    return evaluate(entry, out);
}

static void xs_tick(void)
{
    time_t now = time(NULL);
    for (uint32_t i = 0; i < XS_TABLE_SIZE; i++) {
        xs_entry_t *e = &xs_table[i];
        if (e->occupied && now - e->window_start >= (time_t)xs_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void xs_reset(void)   { memset(xs_table, 0, sizeof(xs_table)); }
static void xs_cleanup(void) { memset(xs_table, 0, sizeof(xs_table)); }

detector_t xmas_scan_detector(void)
{
    detector_t d;
    d.name    = "xmas_scan";
    d.init    = xs_init;
    d.feed    = xs_feed;
    d.tick    = xs_tick;
    d.reset   = xs_reset;
    d.cleanup = xs_cleanup;
    return d;
}
