#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "attacker_profile.h"
#include "capture.h"
#include "config_parser.h"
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

/* Helper: set hardcoded defaults, then overlay values from config file. */
static detector_config_t make_config(const char *name,
                                     int enabled, uint32_t threshold,
                                     uint32_t window_seconds,
                                     float completion_ratio,
                                     uint32_t ban_duration)
{
    detector_config_t cfg;
    cfg.enabled          = enabled;
    cfg.threshold        = threshold;
    cfg.window_seconds   = window_seconds;
    cfg.completion_ratio = completion_ratio;
    cfg.ban_duration     = ban_duration;

    /* Overlay with values from config file (fields not present stay default) */
    config_get(name, &cfg);

    return cfg;
}

static void register_detectors(void)
{
    struct {
        const char *name;
        detector_t (*ctor)(void);
        int      enabled;
        uint32_t threshold;
        uint32_t window_seconds;
        float    completion_ratio;
        uint32_t ban_duration;
    } defs[] = {
        { "syn_flood",      syn_flood_detector,      1,  200, 1, 0.2f, 300 },
        { "port_scan",      port_scan_detector,      1,   20, 5, 0.0f, 600 },
        { "fin_scan",       fin_scan_detector,       1,   20, 5, 0.0f, 600 },
        { "xmas_scan",      xmas_scan_detector,      1,   20, 5, 0.0f, 600 },
        { "ack_scan",       ack_scan_detector,       1,   20, 5, 0.0f, 600 },
        { "synack_flood",   synack_flood_detector,   1,  200, 1, 0.0f, 300 },
        { "ack_flood",      ack_flood_detector,      1, 1000, 1, 0.0f, 300 },
        { "rst_injection",  rst_injection_detector,  1,    5, 3, 0.0f, 600 },
        { "fin_injection",  fin_injection_detector,  1,    5, 3, 0.0f, 600 },
        { "session_hijack", session_hijack_detector, 1,    8,10, 0.0f, 600 },
        { "sockstress",     sockstress_detector,     1,   20, 5, 0.8f, 600 },
    };

    int count = (int)(sizeof(defs) / sizeof(defs[0]));
    for (int i = 0; i < count && detector_count < MAX_DETECTORS; i++) {
        detector_config_t cfg = make_config(
            defs[i].name, defs[i].enabled, defs[i].threshold,
            defs[i].window_seconds, defs[i].completion_ratio,
            defs[i].ban_duration);

        detectors[detector_count] = defs[i].ctor();
        detectors[detector_count].init(&cfg);
        detector_count++;
    }
}

typedef struct {
    char interface[16];
    char config_path[256];
    int  verbose;
} config_t;

static void print_usage(const char *prog)
{
    printf("Usage: %s [OPTIONS]\n"
           "\n"
           "Options:\n"
           "  -i, --interface <name>   Network interface to capture on (default: eno1)\n"
           "  -c, --config <path>      Path to thresholds config file\n"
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
        {"config",    required_argument, NULL, 'c'},
        {"verbose",   no_argument,       NULL, 'v'},
        {"help",      no_argument,       NULL, 'h'},
        {NULL,        0,                 NULL,  0 }
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "i:c:vh", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'i':
                strncpy(cfg.interface, optarg, sizeof(cfg.interface) - 1);
                cfg.interface[sizeof(cfg.interface) - 1] = '\0';
                break;
            case 'c':
                strncpy(cfg.config_path, optarg, sizeof(cfg.config_path) - 1);
                cfg.config_path[sizeof(cfg.config_path) - 1] = '\0';
                break;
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

#define ALERT_FMT "[ALERT] [%s] [%s] %s  src=%s  dst=%s:%u"

    char src_str[16], dst_str[16];

    for (int i = 0; i < detector_count; i++) {
        alert_t alert;
        if (detectors[i].feed(&seg, &alert)) {
            parser_ip_to_str(alert.src_ip, src_str, sizeof(src_str));
            parser_ip_to_str(alert.dst_ip, dst_str, sizeof(dst_str));

            const char *lvl = alert_level_str(alert.level);

            printf(ALERT_FMT "\n", lvl, alert.module,
                   alert.description, src_str, dst_str, alert.dst_port);

            log_write(ALERT_FMT, lvl, alert.module,
                      alert.description, src_str, dst_str, alert.dst_port);

            ap_record_alert(&alert, &seg);
        }
    }

#undef ALERT_FMT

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

    if (cfg.config_path[0] != '\0') {
        if (config_load(cfg.config_path) < 0) {
            fprintf(stderr, "[tcpwatch] warning: could not load config, using defaults\n");
        } else {
            printf("[tcpwatch] loaded config: %s\n", cfg.config_path);
        }
    }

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

    config_free();

    log_write("tcpwatch stopped cleanly");
    log_close();

    printf("\n[tcpwatch] stopped cleanly\n");
    return EXIT_SUCCESS;
}
