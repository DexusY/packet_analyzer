#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "attacker_profile.h"
#include "capture.h"
#include "parser.h"
#include "../modules/detector.h"
#include "../modules/syn_flood/syn_flood.h"
#include "../modules/port_scan/port_scan.h"
#include "../modules/fin_scan/fin_scan.h"
#include "../modules/xmas_scan/xmas_scan.h"
#include "../modules/ack_scan/ack_scan.h"
#include "../modules/synack_flood/synack_flood.h"
#include "../modules/ack_flood/ack_flood.h"
#include "../modules/rst_injection/rst_injection.h"
#include "../modules/fin_injection/fin_injection.h"
#include "../modules/session_hijack/session_hijack.h"
#include "../modules/sockstress/sockstress.h"

#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#define MAX_DETECTORS 16
#define LOG_DIR       "logs"

static volatile sig_atomic_t g_running = 1;
static FILE *g_logfile = NULL;

/* Format a timestamp into buf as "YYYY-MM-DD HH:MM:SS". */
static void fmt_timestamp(char *buf, size_t buf_size)
{
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(buf, buf_size, "%Y-%m-%d %H:%M:%S", &tm);
}

/* Write a formatted line to the log file (if open).  Flushes immediately
   so that entries survive a crash. */
static void log_write(const char *fmt, ...)
{
    if (!g_logfile) return;

    char ts[32];
    fmt_timestamp(ts, sizeof(ts));
    fprintf(g_logfile, "[%s] ", ts);

    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_logfile, fmt, ap);
    va_end(ap);

    fputc('\n', g_logfile);
    fflush(g_logfile);
}

/* Open the log file at logs/<interface>.log.  Creates the logs/ directory
   if it does not exist.  Returns 0 on success, -1 on error. */
static int log_open(const char *interface)
{
    if (mkdir(LOG_DIR, 0755) < 0 && errno != EEXIST) {
        fprintf(stderr, "tcpwatch: cannot create %s/: %s\n",
                LOG_DIR, strerror(errno));
        return -1;
    }

    char path[128];
    snprintf(path, sizeof(path), "%s/%s.log", LOG_DIR, interface);

    g_logfile = fopen(path, "a");
    if (!g_logfile) {
        fprintf(stderr, "tcpwatch: cannot open %s: %s\n",
                path, strerror(errno));
        return -1;
    }

    return 0;
}

static void log_close(void)
{
    if (g_logfile) {
        fclose(g_logfile);
        g_logfile = NULL;
    }
}

static void signal_handler(int sig)
{
    (void)sig;
    g_running = 0;
}

static void install_signal_handlers(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;

    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}

/* All detection modules registered here. */
static detector_t detectors[MAX_DETECTORS];
static int        detector_count = 0;

static void register_detectors(void)
{
    detector_config_t cfg;
    cfg.enabled          = 1;
    cfg.threshold        = 200;
    cfg.window_seconds   = 1;
    cfg.completion_ratio = 0.2f;
    cfg.ban_duration     = 300;

    detectors[detector_count] = syn_flood_detector();
    detectors[detector_count].init(&cfg);
    detector_count++;

    /* Port scan: reuse config but override with port_scan-specific defaults. */
    cfg.threshold      = 20;      /* unique ports within window */
    cfg.window_seconds = 5;
    cfg.ban_duration   = 600;
    cfg.completion_ratio = 0.0f;  /* not used by port_scan */

    detectors[detector_count] = port_scan_detector();
    detectors[detector_count].init(&cfg);
    detector_count++;

    /* FIN / XMAS / ACK scans: same thresholds as port_scan. */
    detectors[detector_count] = fin_scan_detector();
    detectors[detector_count].init(&cfg);
    detector_count++;

    detectors[detector_count] = xmas_scan_detector();
    detectors[detector_count].init(&cfg);
    detector_count++;

    detectors[detector_count] = ack_scan_detector();
    detectors[detector_count].init(&cfg);
    detector_count++;

    /* SYN-ACK flood and ACK flood: volume-based, same window as syn_flood. */
    cfg.threshold      = 200;
    cfg.window_seconds = 1;
    cfg.ban_duration   = 300;

    detectors[detector_count] = synack_flood_detector();
    detectors[detector_count].init(&cfg);
    detector_count++;

    detectors[detector_count] = ack_flood_detector();
    detectors[detector_count].init(&cfg);
    detector_count++;

    /* RST / FIN injection: low threshold — even a few duplicate RST/FIN
       packets for the same connection is abnormal. */
    cfg.threshold      = 5;
    cfg.window_seconds = 3;
    cfg.ban_duration   = 600;

    detectors[detector_count] = rst_injection_detector();
    detectors[detector_count].init(&cfg);
    detector_count++;

    detectors[detector_count] = fin_injection_detector();
    detectors[detector_count].init(&cfg);
    detector_count++;

    /* Session hijack: suspicion score threshold within a window.
       Score accumulates from TTL shifts (3pts), window shifts (2pts),
       SEQ anomalies (3-4pts).  Threshold=8 means ~2 strong anomalies. */
    cfg.threshold      = 8;
    cfg.window_seconds = 10;
    cfg.ban_duration   = 600;

    detectors[detector_count] = session_hijack_detector();
    detectors[detector_count].init(&cfg);
    detector_count++;

    /* Sockstress: many zero-window ACKs from one source to one endpoint.
       threshold = minimum zero-window ACK count,
       completion_ratio = minimum fraction that must be zero-window (0.8 = 80%). */
    cfg.threshold        = 20;
    cfg.window_seconds   = 5;
    cfg.completion_ratio = 0.8f;
    cfg.ban_duration     = 600;

    detectors[detector_count] = sockstress_detector();
    detectors[detector_count].init(&cfg);
    detector_count++;
}

typedef struct {
    char interface[16];
    int  verbose;
} config_t;

static void print_usage(const char *prog)
{
    printf("Usage: %s [OPTIONS]\n"
           "\n"
           "Options:\n"
           "  -i, --interface <name>   Network interface to capture on (default: eno1)\n"
           "  -v, --verbose            Print every TCP segment (not just anomalies)\n"
           "  -h, --help               Show this message\n",
           prog);
}

static config_t parse_args(int argc, char *argv[])
{
    config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    strncpy(cfg.interface, "eno1", sizeof(cfg.interface) - 1);

    static const struct option long_opts[] = {
        {"interface", required_argument, NULL, 'i'},
        {"verbose",   no_argument,       NULL, 'v'},
        {"help",      no_argument,       NULL, 'h'},
        {NULL,        0,                 NULL,  0 }
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "i:vh", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'i': strncpy(cfg.interface, optarg, sizeof(cfg.interface) - 1); break;
            case 'v': cfg.verbose = 1; break;
            case 'h': print_usage(argv[0]); exit(EXIT_SUCCESS);
            default:  print_usage(argv[0]); exit(EXIT_FAILURE);
        }
    }

    return cfg;
}

typedef struct {
    int     verbose;
    time_t  last_tick;
} frame_ctx_t;

static void on_frame(const uint8_t *data, size_t len, void *user)
{
    frame_ctx_t *ctx = (frame_ctx_t *)user;

    tcp_segment_t seg;
    if (parser_parse(data, len, &seg) < 0) return;

    ap_feed_packet(&seg);

    char src_str[16], dst_str[16];

    for (int i = 0; i < detector_count; i++) {
        alert_t alert;
        if (detectors[i].feed(&seg, &alert)) {
            parser_ip_to_str(alert.src_ip, src_str, sizeof(src_str));
            parser_ip_to_str(alert.dst_ip, dst_str, sizeof(dst_str));

            printf("[ALERT] [%s] [%s] %s  src=%s  dst=%s:%u\n",
                   alert_level_str(alert.level),
                   alert.module,
                   alert.description,
                   src_str, dst_str, alert.dst_port);

            log_write("[ALERT] [%s] [%s] %s  src=%s  dst=%s:%u",
                      alert_level_str(alert.level),
                      alert.module,
                      alert.description,
                      src_str, dst_str, alert.dst_port);

            ap_record_alert(&alert, &seg);
        }
    }

    if (ctx->verbose) {
        char flags_str[32];
        parser_ip_to_str(seg.src_ip, src_str, sizeof(src_str));
        parser_ip_to_str(seg.dst_ip, dst_str, sizeof(dst_str));
        parser_flags_to_str(seg.flags, flags_str, sizeof(flags_str));

        printf("%s:%u -> %s:%u  [%s]  seq=%u  ack=%u  win=%u  len=%u\n",
               src_str, seg.src_port,
               dst_str, seg.dst_port,
               flags_str,
               seg.seq_num, seg.ack_num,
               seg.window_size, seg.payload_len);
    }

    /* Tick detectors once per second to expire stale state. */
    time_t now = time(NULL);
    if (now - ctx->last_tick >= 1) {
        for (int i = 0; i < detector_count; i++) {
            detectors[i].tick();
        }
        ctx->last_tick = now;
    }
}

int main(int argc, char *argv[])
{
    config_t cfg = parse_args(argc, argv);

    install_signal_handlers();

    if (log_open(cfg.interface) < 0) {
        fprintf(stderr, "[tcpwatch] warning: logging disabled\n");
    }

    printf("[tcpwatch] starting on interface: %s\n", cfg.interface);
    printf("[tcpwatch] press Ctrl+C to stop\n");

    log_write("tcpwatch started on interface: %s", cfg.interface);

    ap_init();
    register_detectors();

    capture_t cap;
    if (capture_init(&cap, cfg.interface) < 0) {
        return EXIT_FAILURE;
    }

    frame_ctx_t ctx;
    ctx.verbose   = cfg.verbose;
    ctx.last_tick = time(NULL);

    capture_loop(&cap, &g_running, on_frame, &ctx);

    capture_destroy(&cap);

    ap_dump_all();
    ap_cleanup();

    for (int i = 0; i < detector_count; i++) {
        detectors[i].cleanup();
    }

    log_write("tcpwatch stopped cleanly");
    log_close();

    printf("\n[tcpwatch] stopped cleanly\n");
    return EXIT_SUCCESS;
}
