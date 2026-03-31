#include "worker_pool.h"
#include "attacker_profile.h"
#include "db_logger.h"
#include "parser.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ------------------------------------------------------------------ */
/*  Thread-safe log helper                                            */
/* ------------------------------------------------------------------ */

static void worker_log_write(worker_ctx_t *ctx, const char *fmt, ...)
{
    if (!ctx->logfile) return;

    pthread_mutex_lock(&ctx->log_lock);

    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);

    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm);
    fprintf(ctx->logfile, "[%s] ", ts);

    va_list ap;
    va_start(ap, fmt);
    vfprintf(ctx->logfile, fmt, ap);
    va_end(ap);

    fputc('\n', ctx->logfile);
    fflush(ctx->logfile);

    pthread_mutex_unlock(&ctx->log_lock);
}

/* ------------------------------------------------------------------ */
/*  Worker thread entry point                                         */
/* ------------------------------------------------------------------ */

#define ALERT_FMT "[ALERT] [%s] [%s] %s  src=%s  dst=%s:%u"

/* Process a parsed UDP datagram through all UDP detectors. */
static void process_udp(worker_ctx_t *ctx, const udp_segment_t *useg)
{
    /* Build a compatibility shim for attacker_profile and db_logger
       which expect tcp_segment_t.  Only IP/port/TTL fields are used. */
    tcp_segment_t compat;
    memset(&compat, 0, sizeof(compat));
    compat.src_ip   = useg->src_ip;
    compat.dst_ip   = useg->dst_ip;
    compat.src_port = useg->src_port;
    compat.dst_port = useg->dst_port;
    compat.ttl      = useg->ttl;

    ap_feed_packet(&compat);

    char src_str[16], dst_str[16];

    for (int i = 0; i < ctx->udp_detector_count; i++) {
        alert_t alert;
        if (ctx->udp_detectors[i].feed(useg, &alert)) {
            parser_ip_to_str(alert.src_ip, src_str, sizeof(src_str));
            parser_ip_to_str(alert.dst_ip, dst_str, sizeof(dst_str));

            const char *lvl = alert_level_str(alert.level);

            flockfile(stdout);
            printf(ALERT_FMT "\n", lvl, alert.module,
                   alert.description, src_str, dst_str, alert.dst_port);
            funlockfile(stdout);

            worker_log_write(ctx, ALERT_FMT, lvl, alert.module,
                             alert.description, src_str, dst_str,
                             alert.dst_port);

            ap_record_alert(&alert, &compat);
            db_log_alert(&alert, &compat);
        }
    }
}

static void *worker_entry(void *arg)
{
    worker_ctx_t *ctx = (worker_ctx_t *)arg;
    uint8_t frame[RING_SLOT_SIZE];

    for (;;) {
        size_t len = ring_pop(ctx->ring, frame, sizeof(frame));
        if (len == 0) break;   /* shutdown */

        /* Parse — stateless, safe to run concurrently.
           Try TCP first, then UDP. */
        tcp_segment_t seg;
        udp_segment_t useg;
        int is_tcp = (parser_parse(frame, len, &seg) == 0);
        int is_udp = 0;
        if (!is_tcp)
            is_udp = (parser_parse_udp(frame, len, &useg) == 0);

        if (!is_tcp && !is_udp) continue;

        /* Everything below touches shared state — serialise. */
        pthread_mutex_lock(&ctx->process_lock);

        if (is_tcp) {
            ap_feed_packet(&seg);

            char src_str[16], dst_str[16];

            for (int i = 0; i < ctx->detector_count; i++) {
                alert_t alert;
                if (ctx->detectors[i].feed(&seg, &alert)) {
                    parser_ip_to_str(alert.src_ip, src_str, sizeof(src_str));
                    parser_ip_to_str(alert.dst_ip, dst_str, sizeof(dst_str));

                    const char *lvl = alert_level_str(alert.level);

                    flockfile(stdout);
                    printf(ALERT_FMT "\n", lvl, alert.module,
                           alert.description, src_str, dst_str, alert.dst_port);
                    funlockfile(stdout);

                    worker_log_write(ctx, ALERT_FMT, lvl, alert.module,
                                     alert.description, src_str, dst_str,
                                     alert.dst_port);

                    ap_record_alert(&alert, &seg);
                    db_log_alert(&alert, &seg);
                }
            }
        } else {
            process_udp(ctx, &useg);
        }

        /* Tick detectors once per second (whichever worker gets here first). */
        time_t now = time(NULL);
        if (now - ctx->last_tick >= 1) {
            for (int i = 0; i < ctx->detector_count; i++) {
                ctx->detectors[i].tick();
            }
            for (int i = 0; i < ctx->udp_detector_count; i++) {
                ctx->udp_detectors[i].tick();
            }
            ctx->last_tick = now;
        }

        pthread_mutex_unlock(&ctx->process_lock);

        /* Verbose output reads only stack-local data — no lock needed. */
        if (ctx->verbose) {
            if (is_tcp) {
                char v_src[16], v_dst[16], flags_str[32];
                parser_ip_to_str(seg.src_ip, v_src, sizeof(v_src));
                parser_ip_to_str(seg.dst_ip, v_dst, sizeof(v_dst));
                parser_flags_to_str(seg.flags, flags_str, sizeof(flags_str));

                flockfile(stdout);
                printf("%s:%u -> %s:%u  [%s]  seq=%u  ack=%u  win=%u  len=%u\n",
                       v_src, seg.src_port,
                       v_dst, seg.dst_port,
                       flags_str,
                       seg.seq_num, seg.ack_num,
                       seg.window_size, seg.payload_len);
                funlockfile(stdout);
            } else {
                char v_src[16], v_dst[16];
                parser_ip_to_str(useg.src_ip, v_src, sizeof(v_src));
                parser_ip_to_str(useg.dst_ip, v_dst, sizeof(v_dst));

                flockfile(stdout);
                printf("%s:%u -> %s:%u  [UDP]  len=%u\n",
                       v_src, useg.src_port,
                       v_dst, useg.dst_port,
                       useg.payload_len);
                funlockfile(stdout);
            }
        }
    }

    return NULL;
}

#undef ALERT_FMT

/* ------------------------------------------------------------------ */
/*  Public API                                                        */
/* ------------------------------------------------------------------ */

int worker_pool_start(worker_pool_t *pool, ring_buffer_t *ring,
                      detector_t *detectors, int detector_count,
                      udp_detector_t *udp_detectors, int udp_detector_count,
                      int verbose, int num_workers, FILE *logfile)
{
    if (!pool || !ring || num_workers < 1) return -1;

    memset(pool, 0, sizeof(*pool));

    pool->ctx.ring               = ring;
    pool->ctx.detectors          = detectors;
    pool->ctx.detector_count     = detector_count;
    pool->ctx.udp_detectors      = udp_detectors;
    pool->ctx.udp_detector_count = udp_detector_count;
    pool->ctx.verbose            = verbose;
    pool->ctx.last_tick      = time(NULL);
    pool->ctx.logfile        = logfile;

    pthread_mutex_init(&pool->ctx.process_lock, NULL);
    pthread_mutex_init(&pool->ctx.log_lock, NULL);

    pool->threads = malloc(sizeof(pthread_t) * (size_t)num_workers);
    if (!pool->threads) return -1;

    pool->count = 0;
    for (int i = 0; i < num_workers; i++) {
        if (pthread_create(&pool->threads[i], NULL, worker_entry,
                           &pool->ctx) != 0) {
            fprintf(stderr, "[tcpwatch] failed to create worker thread %d\n", i);
            break;
        }
        pool->count++;
    }

    if (pool->count == 0) {
        pthread_mutex_destroy(&pool->ctx.process_lock);
        pthread_mutex_destroy(&pool->ctx.log_lock);
        free(pool->threads);
        pool->threads = NULL;
        return -1;
    }

    return 0;
}

void worker_pool_stop(worker_pool_t *pool)
{
    if (!pool) return;

    for (int i = 0; i < pool->count; i++) {
        pthread_join(pool->threads[i], NULL);
    }

    pthread_mutex_destroy(&pool->ctx.process_lock);
    pthread_mutex_destroy(&pool->ctx.log_lock);

    free(pool->threads);
    pool->threads = NULL;
    pool->count   = 0;
}
