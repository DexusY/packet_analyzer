#include "fin_scan.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * FIN scan detection: a source IP sends TCP packets with only the FIN flag
 * set to many destination ports.  Open ports silently drop the packet,
 * closed ports reply with RST — the scanner infers port state from the
 * absence of a response.
 *
 * Detection: count unique dst ports per src IP that receive a bare FIN
 * within a time window.  Alert when the count exceeds the threshold.
 */

#define FS_TABLE_SIZE  256
#define FS_TABLE_MASK  (FS_TABLE_SIZE - 1)
#define PORT_SET_BYTES 8192

typedef struct {
    uint32_t src_ip;
    uint8_t  port_set[PORT_SET_BYTES];
    uint32_t unique_ports;
    uint32_t pkt_count;
    time_t   window_start;
    int      occupied;
} fs_entry_t;

static detector_config_t fs_cfg;
static fs_entry_t        fs_table[FS_TABLE_SIZE];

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

static fs_entry_t *table_find_or_insert(uint32_t src_ip)
{
    uint32_t idx = ip_hash(src_ip) & FS_TABLE_MASK;

    for (uint32_t i = 0; i < FS_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & FS_TABLE_MASK;
        fs_entry_t *e = &fs_table[slot];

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

static int evaluate(const fs_entry_t *entry, alert_t *out)
{
    if (entry->unique_ports < fs_cfg.threshold) return 0;

    alert_level_t level;
    if (entry->unique_ports > fs_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->unique_ports > fs_cfg.threshold * 4) level = ALERT_HIGH;
    else                                                  level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level  = level;
    out->module = "fin_scan";
    out->src_ip = entry->src_ip;

    snprintf(out->description, sizeof(out->description),
             "FIN scan detected: %u unique ports probed, %u packets "
             "in %us window (threshold=%u)",
             entry->unique_ports, entry->pkt_count,
             fs_cfg.window_seconds, fs_cfg.threshold);
    return 1;
}

static int fs_init(const detector_config_t *cfg)
{
    fs_cfg = *cfg;
    memset(fs_table, 0, sizeof(fs_table));
    return 0;
}

static int fs_feed(const tcp_segment_t *seg, alert_t *out)
{
    if (!fs_cfg.enabled) return 0;

    /* Bare FIN: only FIN set, no SYN/ACK/RST/PSH/URG. */
    if (seg->flags != TCP_FIN) return 0;

    fs_entry_t *entry = table_find_or_insert(seg->src_ip);
    if (!entry) return 0;

    time_t now = time(NULL);
    if (entry->window_start == 0) entry->window_start = now;

    if (now - entry->window_start >= (time_t)fs_cfg.window_seconds) {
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

static void fs_tick(void)
{
    time_t now = time(NULL);
    for (uint32_t i = 0; i < FS_TABLE_SIZE; i++) {
        fs_entry_t *e = &fs_table[i];
        if (e->occupied && now - e->window_start >= (time_t)fs_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void fs_reset(void)   { memset(fs_table, 0, sizeof(fs_table)); }
static void fs_cleanup(void) { memset(fs_table, 0, sizeof(fs_table)); }

detector_t fin_scan_detector(void)
{
    detector_t d;
    d.name    = "fin_scan";
    d.init    = fs_init;
    d.feed    = fs_feed;
    d.tick    = fs_tick;
    d.reset   = fs_reset;
    d.cleanup = fs_cleanup;
    return d;
}
