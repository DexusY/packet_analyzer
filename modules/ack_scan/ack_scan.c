#include "ack_scan.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * ACK scan detection: a source IP sends TCP packets with only the ACK flag
 * set to many destination ports.  Both open and closed ports respond with RST,
 * but filtered (firewalled) ports either drop the packet or send ICMP
 * unreachable — the scanner uses this to map firewall rules.
 *
 * Detection: count unique dst ports per src IP that receive a bare ACK
 * (without an established connection) within a time window.  Alert when the
 * count exceeds the threshold.
 *
 * Note: legitimate ACK packets are part of established connections.  A high
 * volume of ACKs to many *different* ports from a single source — without
 * prior SYN handshakes — is the distinguishing signal.
 */

#define AS_TABLE_SIZE  256
#define AS_TABLE_MASK  (AS_TABLE_SIZE - 1)
#define PORT_SET_BYTES 8192

typedef struct {
    uint32_t src_ip;
    uint8_t  port_set[PORT_SET_BYTES];
    uint32_t unique_ports;
    uint32_t pkt_count;
    time_t   window_start;
    int      occupied;
} as_entry_t;

static detector_config_t as_cfg;
static as_entry_t        as_table[AS_TABLE_SIZE];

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

static as_entry_t *table_find_or_insert(uint32_t src_ip)
{
    uint32_t idx = ip_hash(src_ip) & AS_TABLE_MASK;

    for (uint32_t i = 0; i < AS_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & AS_TABLE_MASK;
        as_entry_t *e = &as_table[slot];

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

static int evaluate(const as_entry_t *entry, alert_t *out)
{
    if (entry->unique_ports < as_cfg.threshold) return 0;

    alert_level_t level;
    if (entry->unique_ports > as_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->unique_ports > as_cfg.threshold * 4) level = ALERT_HIGH;
    else                                                  level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level  = level;
    out->module = "ack_scan";
    out->src_ip = entry->src_ip;

    snprintf(out->description, sizeof(out->description),
             "ACK scan detected: %u unique ports probed, %u packets "
             "in %us window (threshold=%u)",
             entry->unique_ports, entry->pkt_count,
             as_cfg.window_seconds, as_cfg.threshold);
    return 1;
}

static int as_init(const detector_config_t *cfg)
{
    as_cfg = *cfg;
    memset(as_table, 0, sizeof(as_table));
    return 0;
}

static int as_feed(const tcp_segment_t *seg, alert_t *out)
{
    if (!as_cfg.enabled) return 0;

    /* Bare ACK: only ACK set, no SYN/FIN/RST/PSH/URG.
       In a normal flow, bare ACKs go to known ports on established connections.
       A scan sends bare ACKs to many different ports. */
    if (seg->flags != TCP_ACK) return 0;

    as_entry_t *entry = table_find_or_insert(seg->src_ip);
    if (!entry) return 0;

    time_t now = time(NULL);
    if (entry->window_start == 0) entry->window_start = now;

    if (now - entry->window_start >= (time_t)as_cfg.window_seconds) {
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

static void as_tick(void)
{
    time_t now = time(NULL);
    for (uint32_t i = 0; i < AS_TABLE_SIZE; i++) {
        as_entry_t *e = &as_table[i];
        if (e->occupied && now - e->window_start >= (time_t)as_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void as_reset(void)   { memset(as_table, 0, sizeof(as_table)); }
static void as_cleanup(void) { memset(as_table, 0, sizeof(as_table)); }

detector_t ack_scan_detector(void)
{
    detector_t d;
    d.name    = "ack_scan";
    d.init    = as_init;
    d.feed    = as_feed;
    d.tick    = as_tick;
    d.reset   = as_reset;
    d.cleanup = as_cleanup;
    return d;
}
