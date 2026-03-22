#include "port_scan.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * Port scan detection: track unique destination ports that each source IP
 * sends SYN packets to within a sliding time window.  If the count exceeds
 * the configured threshold, raise an alert.
 *
 * Hash table layout:
 *   Key   = source IP
 *   Value = bitset of destination ports seen + SYN counter + timestamps
 *
 * The port bitset uses 65536/8 = 8192 bytes per entry, so the table is
 * kept small (256 entries).  Stale entries are reclaimed by tick().
 */

#define PS_TABLE_SIZE  256
#define PS_TABLE_MASK  (PS_TABLE_SIZE - 1)
#define PORT_SET_BYTES 8192   /* 65536 bits = one bit per TCP port */

typedef struct {
    uint32_t src_ip;
    uint8_t  port_set[PORT_SET_BYTES];
    uint32_t unique_ports;    /* cached popcount of port_set */
    uint32_t syn_count;       /* total SYN packets in window  */
    time_t   window_start;
    int      occupied;
} ps_entry_t;

static detector_config_t ps_cfg;
static ps_entry_t        ps_table[PS_TABLE_SIZE];

/* ---- helpers ---------------------------------------------------------- */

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

/* ---- table operations ------------------------------------------------- */

static ps_entry_t *table_find_or_insert(uint32_t src_ip)
{
    uint32_t idx = ip_hash(src_ip) & PS_TABLE_MASK;

    for (uint32_t i = 0; i < PS_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & PS_TABLE_MASK;
        ps_entry_t *e = &ps_table[slot];

        if (!e->occupied) {
            memset(e, 0, sizeof(*e));
            e->src_ip   = src_ip;
            e->occupied = 1;
            return e;
        }

        if (e->src_ip == src_ip) {
            return e;
        }
    }

    return NULL;    /* table full */
}

/* ---- alert evaluation ------------------------------------------------- */

static int evaluate(const ps_entry_t *entry, alert_t *out)
{
    if (entry->unique_ports < ps_cfg.threshold) return 0;

    alert_level_t level;
    if (entry->unique_ports > ps_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->unique_ports > ps_cfg.threshold * 4) level = ALERT_HIGH;
    else                                                  level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level  = level;
    out->module = "port_scan";
    out->src_ip = entry->src_ip;

    snprintf(out->description, sizeof(out->description),
             "Port scan detected: %u unique ports probed, %u SYN packets "
             "in %us window (threshold=%u)",
             entry->unique_ports, entry->syn_count,
             ps_cfg.window_seconds, ps_cfg.threshold);

    return 1;
}

/* ---- detector interface ----------------------------------------------- */

static int ps_init(const detector_config_t *cfg)
{
    ps_cfg = *cfg;
    memset(ps_table, 0, sizeof(ps_table));
    return 0;
}

static int ps_feed(const tcp_segment_t *seg, alert_t *out)
{
    if (!ps_cfg.enabled) return 0;

    /* Only care about SYN-only packets (no ACK) — the opening probe. */
    int is_syn = (seg->flags & TCP_SYN) && !(seg->flags & TCP_ACK);
    if (!is_syn) return 0;

    ps_entry_t *entry = table_find_or_insert(seg->src_ip);
    if (!entry) return 0;

    time_t now = time(NULL);

    if (entry->window_start == 0) {
        entry->window_start = now;
    }

    /* Window expired — reset and start fresh. */
    if (now - entry->window_start >= (time_t)ps_cfg.window_seconds) {
        uint32_t saved_ip = entry->src_ip;
        memset(entry, 0, sizeof(*entry));
        entry->src_ip       = saved_ip;
        entry->occupied     = 1;
        entry->window_start = now;
    }

    entry->syn_count++;
    port_set_add(entry->port_set, seg->dst_port, &entry->unique_ports);

    return evaluate(entry, out);
}

static void ps_tick(void)
{
    time_t now = time(NULL);

    for (uint32_t i = 0; i < PS_TABLE_SIZE; i++) {
        ps_entry_t *e = &ps_table[i];
        if (!e->occupied) continue;

        if (now - e->window_start >= (time_t)ps_cfg.window_seconds * 2) {
            e->occupied = 0;
        }
    }
}

static void ps_reset(void)
{
    memset(ps_table, 0, sizeof(ps_table));
}

static void ps_cleanup(void)
{
    memset(ps_table, 0, sizeof(ps_table));
}

detector_t port_scan_detector(void)
{
    detector_t d;
    d.name    = "port_scan";
    d.init    = ps_init;
    d.feed    = ps_feed;
    d.tick    = ps_tick;
    d.reset   = ps_reset;
    d.cleanup = ps_cleanup;
    return d;
}
