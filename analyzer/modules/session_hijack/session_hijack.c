#include "session_hijack.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/*
 * Session hijack detection.
 *
 * A session hijack occurs when an attacker injects packets into an
 * established TCP connection, impersonating one of the endpoints.  The
 * attacker must guess (or sniff) the current sequence numbers and spoof
 * the source IP of one peer.
 *
 * Without a full TCP state machine we can still detect hijacking by
 * tracking lightweight per-connection baselines and watching for anomalies
 * that indicate a *different host* suddenly speaks on a flow:
 *
 *   1. TTL shift        — IP TTL changes by more than a few hops mid-stream.
 *                          Different physical origin = different route.
 *
 *   2. Window size shift — TCP advertised window changes drastically.
 *                          Different TCP stack = different window tuning.
 *
 *   3. SEQ discontinuity — Sequence number jumps backwards or far beyond
 *                          the expected window.  Legitimate stacks advance
 *                          SEQ monotonically within a bounded range.
 *
 *   4. Duplicate SEQ     — Multiple *different* payloads for the same SEQ
 *                          region.  We approximate this by counting data
 *                          packets whose SEQ falls behind the high-water mark.
 *
 * Each anomaly adds to a per-connection suspicion score.  When the score
 * exceeds a threshold within the detection window, an alert fires.
 *
 * Key = full 4-tuple (src_ip, src_port, dst_ip, dst_port).
 */

#define SH_TABLE_SIZE 4096
#define SH_TABLE_MASK (SH_TABLE_SIZE - 1)

/* Suspicion weights */
#define WEIGHT_TTL_SHIFT     3
#define WEIGHT_WIN_SHIFT     2
#define WEIGHT_SEQ_BACKWARD  4
#define WEIGHT_SEQ_FAR_AHEAD 3

/* Thresholds for "shift" detection */
#define TTL_SHIFT_MAX       10   /* hops — CDN/anycast routing can legitimately
                                    shift TTL by 4-10 hops between edge nodes;
                                    real hijackers are 15+ hops away */
#define WIN_SHIFT_RATIO      4   /* window shrank to 1/4 of established baseline */
#define SEQ_FAR_AHEAD   200000   /* bytes — well beyond a normal burst */

typedef struct {
    /* 4-tuple key */
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;

    /* Baselines (captured from the first data packets) */
    uint8_t  base_ttl;
    uint16_t base_window;
    uint32_t seq_high;        /* highest SEQ + payload_len seen so far */
    int      baseline_set;    /* non-zero once we have initial values */

    /* Anomaly tracking */
    uint32_t suspicion;       /* cumulative score in current window */
    uint32_t anomaly_count;   /* total anomaly events */
    uint32_t ttl_shifts;
    uint32_t win_shifts;
    uint32_t seq_anomalies;
    time_t   window_start;
    time_t   last_activity;

    int      occupied;
    int      alerted;
} sh_entry_t;

static detector_config_t sh_cfg;
static sh_entry_t        sh_table[SH_TABLE_SIZE];

/* ---- hash --------------------------------------------------------- */

static uint32_t tuple_hash(uint32_t sip, uint16_t sp, uint32_t dip, uint16_t dp)
{
    uint64_t v = ((uint64_t)sip << 32) | dip;
    v ^= ((uint64_t)sp << 16) | dp;
    v = (v ^ (v >> 16)) * 0x45d9f3bULL;
    v = (v ^ (v >> 16)) * 0x45d9f3bULL;
    v =  v ^ (v >> 16);
    return (uint32_t)v;
}

static sh_entry_t *table_find_or_insert(uint32_t sip, uint16_t sp,
                                        uint32_t dip, uint16_t dp)
{
    uint32_t idx = tuple_hash(sip, sp, dip, dp) & SH_TABLE_MASK;

    for (uint32_t i = 0; i < SH_TABLE_SIZE; i++) {
        uint32_t slot = (idx + i) & SH_TABLE_MASK;
        sh_entry_t *e = &sh_table[slot];

        if (!e->occupied) {
            memset(e, 0, sizeof(*e));
            e->src_ip   = sip;
            e->src_port = sp;
            e->dst_ip   = dip;
            e->dst_port = dp;
            e->occupied = 1;
            return e;
        }
        if (e->src_ip == sip && e->src_port == sp &&
            e->dst_ip == dip && e->dst_port == dp)
            return e;
    }
    static int warned;
    if (!warned) { fprintf(stderr, "[session_hijack] hash table full, dropping entries\n"); warned = 1; }
    return NULL;
}

/* ---- seq arithmetic (handles wrapping) ----------------------------- */

/* Return non-zero if seq_a is "before" seq_b in 32-bit wrapping space. */
static int seq_before(uint32_t a, uint32_t b)
{
    return (int32_t)(a - b) < 0;
}

/* ---- alert -------------------------------------------------------- */

static int build_alert(const sh_entry_t *e, alert_t *out)
{
    if (e->suspicion < sh_cfg.threshold) return 0;

    alert_level_t level;
    if (e->suspicion > sh_cfg.threshold * 5)      level = ALERT_CRITICAL;
    else if (e->suspicion > sh_cfg.threshold * 2)  level = ALERT_HIGH;
    else                                           level = ALERT_MEDIUM;

    memset(out, 0, sizeof(*out));
    out->level    = level;
    out->module   = "session_hijack";
    out->src_ip   = e->src_ip;
    out->dst_ip   = e->dst_ip;
    out->dst_port = e->dst_port;

    snprintf(out->description, sizeof(out->description),
             "Session hijack suspected: score=%u "
             "(TTL shifts=%u, window shifts=%u, SEQ anomalies=%u) "
             "on connection %u->%u in %us window",
             e->suspicion,
             e->ttl_shifts, e->win_shifts, e->seq_anomalies,
             e->src_port, e->dst_port,
             sh_cfg.window_seconds);
    return 1;
}

/* ---- detector interface ------------------------------------------- */

static int sh_init(const detector_config_t *cfg)
{
    sh_cfg = *cfg;
    memset(sh_table, 0, sizeof(sh_table));
    return 0;
}

static int sh_feed(const tcp_segment_t *seg, alert_t *out)
{
    if (!sh_cfg.enabled) return 0;

    /* We only analyse data-bearing or ACK packets on what look like
       established connections.  Skip bare SYN (handshake). */
    if ((seg->flags & TCP_SYN) && !(seg->flags & TCP_ACK)) return 0;

    sh_entry_t *e = table_find_or_insert(seg->src_ip, seg->src_port,
                                         seg->dst_ip, seg->dst_port);
    if (!e) return 0;

    time_t now = time(NULL);
    e->last_activity = now;

    if (e->window_start == 0) e->window_start = now;

    /* Window expired — reset suspicion score (but keep baselines). */
    if (now - e->window_start >= (time_t)sh_cfg.window_seconds) {
        e->suspicion     = 0;
        e->ttl_shifts    = 0;
        e->win_shifts    = 0;
        e->seq_anomalies = 0;
        e->window_start  = now;
        e->alerted       = 0;
    }

    /* --- Establish baselines from early packets -------------------- */
    if (!e->baseline_set) {
        e->base_ttl    = seg->ttl;
        e->base_window = seg->window_size;
        e->seq_high    = seg->seq_num + seg->payload_len;
        e->baseline_set = 1;
        return 0;   /* no anomaly possible on first packet */
    }

    /* --- Anomaly checks -------------------------------------------- */

    /* 1. TTL shift */
    int ttl_diff = abs((int)seg->ttl - (int)e->base_ttl);
    if (ttl_diff > TTL_SHIFT_MAX) {
        e->suspicion += WEIGHT_TTL_SHIFT;
        e->ttl_shifts++;
        e->anomaly_count++;
    }

    /* 2. Window size shift — only flag unexpected shrinkage against the
     * initial established baseline.  base_window is set once and kept
     * stable so that normal TCP slow-start growth followed by a return
     * to a lower steady-state does not look like a suspicious shrink.
     * An attacker injecting packets with a fresh TCP stack will advertise
     * a window far smaller than what the original host established. */
    if (e->base_window > 0 && seg->window_size > 0) {
        if (seg->window_size < e->base_window / WIN_SHIFT_RATIO) {
            e->win_shifts++;
            e->anomaly_count++;
            /* Window oscillation is normal on active TLS connections.
             * Only add to score when a TTL shift is also present —
             * TTL shifts confirm the packets are coming from a
             * different network path, which is the key indicator of
             * a hijacker.  SEQ anomalies alone (retransmissions) are
             * not sufficient corroboration. */
            if (e->ttl_shifts > 0)
                e->suspicion += WEIGHT_WIN_SHIFT;
        }
    }

    /* 3. Sequence number anomalies */
    uint32_t seg_end = seg->seq_num + seg->payload_len;

    if (seg->payload_len > 0) {
        /* 3a. SEQ went backwards (retransmit-like from hijacker).
         * Require TTL-shift corroboration — without it a backward SEQ is
         * almost certainly a normal TCP retransmission, which is
         * indistinguishable at this layer.  Real hijackers arrive from a
         * different network path and will show a TTL change first. */
        if (seq_before(seg_end, e->seq_high) && e->seq_high - seg_end > 1) {
            e->seq_anomalies++;
            e->anomaly_count++;
            if (e->ttl_shifts > 0)
                e->suspicion += WEIGHT_SEQ_BACKWARD;
        }
        /* 3b. SEQ jumped far ahead (skipped a huge range) */
        else if (seq_before(e->seq_high, seg->seq_num) &&
                 seg->seq_num - e->seq_high > SEQ_FAR_AHEAD) {
            e->suspicion += WEIGHT_SEQ_FAR_AHEAD;
            e->seq_anomalies++;
            e->anomaly_count++;
        }
    }

    /* Update high-water mark */
    if (seq_before(e->seq_high, seg_end))
        e->seq_high = seg_end;

    int fired = build_alert(e, out);
    if (fired && !e->alerted) { e->alerted = 1; return 1; }
    return 0;
}

static void sh_tick(void)
{
    time_t now = time(NULL);
    for (uint32_t i = 0; i < SH_TABLE_SIZE; i++) {
        sh_entry_t *e = &sh_table[i];
        if (!e->occupied) continue;
        /* Expire connections idle for 2x the detection window. */
        if (now - e->last_activity >= (time_t)sh_cfg.window_seconds * 2)
            e->occupied = 0;
    }
}

static void sh_reset(void)   { memset(sh_table, 0, sizeof(sh_table)); }
static void sh_cleanup(void) { memset(sh_table, 0, sizeof(sh_table)); }

detector_t session_hijack_detector(void)
{
    detector_t d;
    d.name    = "session_hijack";
    d.init    = sh_init;
    d.feed    = sh_feed;
    d.tick    = sh_tick;
    d.reset   = sh_reset;
    d.cleanup = sh_cleanup;
    return d;
}
