#include "rst_injection.h"

#include "../hash_utils.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * RST injection detection.
 *
 * An attacker forges TCP RST packets (often with spoofed source IPs) to
 * tear down established connections between two hosts.  The forged RSTs
 * target a specific connection — same src/dst IP and port tuple.
 *
 * A legitimate RST is a single packet per connection teardown.  Seeing
 * multiple RST packets for the same connection flow in a short window is
 * a strong indicator of injection.
 *
 * Key = full 4-tuple (src_ip, src_port, dst_ip, dst_port).
 * We count RST packets per connection; if the count exceeds the threshold
 * within the window, we raise an alert.
 *
 * Default threshold is deliberately low (e.g. 5) because even a few
 * duplicate RSTs for one connection is abnormal.
 */

#define RI_TABLE_SIZE  4096
#define RI_TABLE_MASK  (RI_TABLE_SIZE - 1)
#define RI_MAX_SEQS    32   /* unique SEQ values tracked per flow */

typedef struct {
    uint32_t src_ip;
    uint16_t src_port;
    uint32_t dst_ip;
    uint16_t dst_port;
    uint32_t rst_count;
    uint32_t seq_set[RI_MAX_SEQS];  /* distinct RST sequence numbers seen */
    uint8_t  seq_count;             /* how many unique SEQ values */
    time_t   window_start;
    int      occupied;
    int      alerted;
} ri_entry_t;

static detector_config_t ri_cfg;
static ri_entry_t        ri_table[RI_TABLE_SIZE];

static ri_entry_t *table_find_or_insert(uint32_t src, uint16_t sport,
                                        uint32_t dst, uint16_t dport)
{
    uint32_t idx = flow_hash4(src, sport, dst, dport) & RI_TABLE_MASK;

    for (uint32_t i = 0; i < RI_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & RI_TABLE_MASK;
        ri_entry_t *e = &ri_table[slot];

        if (!e->occupied) {
            memset(e, 0, sizeof(*e));
            e->src_ip   = src;
            e->src_port = sport;
            e->dst_ip   = dst;
            e->dst_port = dport;
            e->occupied = 1;
            return e;
        }
        if (e->src_ip == src && e->src_port == sport &&
            e->dst_ip == dst && e->dst_port == dport)
            return e;
    }
    static int warned;
    if (!warned) { fprintf(stderr, "[rst_injection] hash table full, dropping entries\n"); warned = 1; }
    return NULL;
}

static int evaluate(const ri_entry_t *entry, alert_t *out)
{
    /*
     * Key distinction: legitimate RSTs (OS responding to stale data after
     * connection close) all carry the same sequence number — the local
     * side's last send-next, which does not advance after teardown.
     *
     * RST injection probes the victim's receive window by trying many
     * different sequence numbers.  Alert when enough distinct SEQ values
     * are seen on the same flow, not on raw RST count.
     */
    if (entry->seq_count < ri_cfg.threshold) return 0;

    alert_level_t level;
    if (entry->seq_count > ri_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->seq_count > ri_cfg.threshold * 4) level = ALERT_HIGH;
    else                                               level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level    = level;
    out->module   = "rst_injection";
    out->src_ip   = entry->src_ip;
    out->dst_ip   = entry->dst_ip;
    out->dst_port = entry->dst_port;

    snprintf(out->description, sizeof(out->description),
             "RST injection detected: %u RST packets (%u unique SEQ) "
             "for same connection in %us window (threshold=%u unique SEQ)",
             entry->rst_count, entry->seq_count,
             ri_cfg.window_seconds, ri_cfg.threshold);
    return 1;
}

static int ri_init(const detector_config_t *cfg)
{
    ri_cfg = *cfg;
    memset(ri_table, 0, sizeof(ri_table));
    return 0;
}

static int ri_feed(const tcp_segment_t *seg, alert_t *out)
{
    if (!ri_cfg.enabled) return 0;

    /* Only RST packets (RST may appear with ACK). */
    if (!(seg->flags & TCP_RST)) return 0;

    ri_entry_t *entry = table_find_or_insert(seg->src_ip, seg->src_port,
                                             seg->dst_ip, seg->dst_port);
    if (!entry) return 0;

    time_t now = time(NULL);
    if (entry->window_start == 0) entry->window_start = now;

    if (now - entry->window_start >= (time_t)ri_cfg.window_seconds) {
        uint32_t s_src   = entry->src_ip;
        uint16_t s_sport = entry->src_port;
        uint32_t s_dst   = entry->dst_ip;
        uint16_t s_dport = entry->dst_port;
        memset(entry, 0, sizeof(*entry));
        entry->src_ip       = s_src;
        entry->src_port     = s_sport;
        entry->dst_ip       = s_dst;
        entry->dst_port     = s_dport;
        entry->occupied     = 1;
        entry->window_start = now;
    }

    entry->rst_count++;

    /* record unique SEQ values (capped at RI_MAX_SEQS) */
    if (entry->seq_count < RI_MAX_SEQS) {
        int found = 0;
        for (uint8_t i = 0; i < entry->seq_count; i++) {
            if (entry->seq_set[i] == seg->seq_num) { found = 1; break; }
        }
        if (!found)
            entry->seq_set[entry->seq_count++] = seg->seq_num;
    }

    int fired = evaluate(entry, out);
    if (fired && !entry->alerted) { entry->alerted = 1; return 1; }
    return 0;
}

static void ri_tick(void)
{
    time_t now = time(NULL);
    for (uint32_t i = 0; i < RI_TABLE_SIZE; i++) {
        ri_entry_t *e = &ri_table[i];
        if (e->occupied && now - e->window_start >= (time_t)ri_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void ri_reset(void)   { memset(ri_table, 0, sizeof(ri_table)); }
static void ri_cleanup(void) { memset(ri_table, 0, sizeof(ri_table)); }

detector_t rst_injection_detector(void)
{
    detector_t d;
    d.name    = "rst_injection";
    d.init    = ri_init;
    d.feed    = ri_feed;
    d.tick    = ri_tick;
    d.reset   = ri_reset;
    d.cleanup = ri_cleanup;
    return d;
}
