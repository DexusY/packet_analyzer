#include "fin_injection.h"

#include "../hash_utils.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * FIN injection detection.
 *
 * An attacker forges TCP FIN (or FIN+ACK) packets to force-close
 * established connections between two hosts.  Unlike a FIN *scan*
 * (bare FIN to many different ports), FIN injection targets the
 * *same* connection repeatedly.
 *
 * A legitimate FIN is a single packet per graceful connection close.
 * Multiple FIN packets for the same flow in a short window is abnormal.
 *
 * Key = full 4-tuple (src_ip, src_port, dst_ip, dst_port).
 * Count FIN packets per connection; alert when count exceeds threshold.
 *
 * We match any packet with FIN set (FIN, FIN+ACK, FIN+PSH+ACK, etc.)
 * but exclude packets that also have SYN or RST, which are handled by
 * other detectors.
 */

#define FI_TABLE_SIZE  4096
#define FI_TABLE_MASK  (FI_TABLE_SIZE - 1)
#define FI_MAX_SEQS    32   /* unique SEQ values tracked per flow */

typedef struct {
    uint32_t src_ip;
    uint16_t src_port;
    uint32_t dst_ip;
    uint16_t dst_port;
    uint32_t fin_count;
    uint32_t seq_set[FI_MAX_SEQS];  /* distinct FIN sequence numbers seen */
    uint8_t  seq_count;             /* how many unique SEQ values */
    time_t   window_start;
    int      occupied;
    int      alerted;
} fi_entry_t;

static detector_config_t fi_cfg;
static fi_entry_t        fi_table[FI_TABLE_SIZE];

static fi_entry_t *table_find_or_insert(uint32_t src, uint16_t sport,
                                        uint32_t dst, uint16_t dport)
{
    uint32_t idx = flow_hash4(src, sport, dst, dport) & FI_TABLE_MASK;

    for (uint32_t i = 0; i < FI_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & FI_TABLE_MASK;
        fi_entry_t *e = &fi_table[slot];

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
    if (!warned) { fprintf(stderr, "[fin_injection] hash table full, dropping entries\n"); warned = 1; }
    return NULL;
}

static int evaluate(const fi_entry_t *entry, alert_t *out)
{
    /*
     * Legitimate FIN retransmissions (TCP timer retry) carry the same
     * sequence number each time — the sender's last send-next does not
     * advance while waiting for the FIN to be acknowledged.
     *
     * FIN injection probes the receive window with different sequence
     * numbers.  Alert on unique SEQ count, not raw FIN count.
     */
    if (entry->seq_count < fi_cfg.threshold) return 0;

    alert_level_t level;
    if (entry->seq_count > fi_cfg.threshold * 10)     level = ALERT_CRITICAL;
    else if (entry->seq_count > fi_cfg.threshold * 4) level = ALERT_HIGH;
    else                                               level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level    = level;
    out->module   = "fin_injection";
    out->src_ip   = entry->src_ip;
    out->dst_ip   = entry->dst_ip;
    out->dst_port = entry->dst_port;

    snprintf(out->description, sizeof(out->description),
             "FIN injection detected: %u FIN packets (%u unique SEQ) "
             "for same connection in %us window (threshold=%u unique SEQ)",
             entry->fin_count, entry->seq_count,
             fi_cfg.window_seconds, fi_cfg.threshold);
    return 1;
}

static int fi_init(const detector_config_t *cfg)
{
    fi_cfg = *cfg;
    memset(fi_table, 0, sizeof(fi_table));
    return 0;
}

static int fi_feed(const tcp_segment_t *seg, alert_t *out)
{
    if (!fi_cfg.enabled) return 0;

    /* FIN set, but not SYN or RST (those are other attack types). */
    if (!(seg->flags & TCP_FIN)) return 0;
    if (seg->flags & (TCP_SYN | TCP_RST)) return 0;

    fi_entry_t *entry = table_find_or_insert(seg->src_ip, seg->src_port,
                                             seg->dst_ip, seg->dst_port);
    if (!entry) return 0;

    time_t now = time(NULL);
    if (entry->window_start == 0) entry->window_start = now;

    if (now - entry->window_start >= (time_t)fi_cfg.window_seconds) {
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

    entry->fin_count++;

    /* record unique SEQ values (capped at FI_MAX_SEQS) */
    if (entry->seq_count < FI_MAX_SEQS) {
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

static void fi_tick(void)
{
    time_t now = time(NULL);
    for (uint32_t i = 0; i < FI_TABLE_SIZE; i++) {
        fi_entry_t *e = &fi_table[i];
        if (e->occupied && now - e->window_start >= (time_t)fi_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void fi_reset(void)   { memset(fi_table, 0, sizeof(fi_table)); }
static void fi_cleanup(void) { memset(fi_table, 0, sizeof(fi_table)); }

detector_t fin_injection_detector(void)
{
    detector_t d;
    d.name    = "fin_injection";
    d.init    = fi_init;
    d.feed    = fi_feed;
    d.tick    = fi_tick;
    d.reset   = fi_reset;
    d.cleanup = fi_cleanup;
    return d;
}
