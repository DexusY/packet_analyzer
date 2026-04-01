#include "attacker_profile.h"
#include "capture.h"
#include "config_parser.h"
#include "db_logger.h"
#include "parser.h"
#include "ring_buffer.h"
#include "worker_pool.h"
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
#include "../modules/udp_flood/udp_flood.h"
#include "../modules/udp_port_scan/udp_port_scan.h"
#include "../modules/dns_amplification/dns_amplification.h"
#include "../modules/ntp_amplification/ntp_amplification.h"
#include "../modules/ssdp_reflection/ssdp_reflection.h"
#include "../modules/memcached_amplification/memcached_amplification.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_DETECTORS     16
#define MAX_UDP_DETECTORS  8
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
    sa.sa_flags = 0;

    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}

/* All detection modules registered here. */
static detector_t     detectors[MAX_DETECTORS];
static int            detector_count = 0;
static udp_detector_t udp_detectors[MAX_UDP_DETECTORS];
static int            udp_detector_count = 0;

/*
 * Build a detector_config_t using a three-level priority chain:
 *
 *   1. Compiled-in defaults   (lowest priority — always applied)
 *   2. .conf file             (overlay — only if -c was given and section exists)
 *   3. database attack_config (overlay — only if DB connected and row exists)
 *
 * This means the database always wins over the file, but if no DB row
 * exists for a module the .conf value (or default) is preserved.  On the
 * very first run — before attack_config is populated — the .conf file
 * provides all thresholds exactly as before.
 */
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

    /* Layer 2: overlay with .conf file (missing keys leave cfg unchanged). */
    config_get(name, &cfg);

    /* Layer 3: overlay with database attack_config (highest priority).
       db_load_config() is a no-op when the DB is unavailable or the table
       has no row for this module, so cfg is left intact in those cases. */
    int db_rc = db_load_config(name, &cfg);
    if (db_rc == 1)
        fprintf(stderr, "[config] %-24s loaded from database\n", name);
    else if (db_rc == 0)
        fprintf(stderr, "[config] %-24s using file/default (no DB row)\n", name);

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
        { "ack_flood",      ack_flood_detector,      1,  200, 1, 0.0f, 300 },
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

    /* UDP detection modules. */
    struct {
        const char *name;
        udp_detector_t (*ctor)(void);
        int      enabled;
        uint32_t threshold;
        uint32_t window_seconds;
        float    completion_ratio;
        uint32_t ban_duration;
    } udp_defs[] = {
        { "udp_flood",                udp_flood_detector,                1, 500, 1, 0.0f, 300 },
        { "udp_port_scan",            udp_port_scan_detector,            1,  20, 5, 0.0f, 600 },
        { "dns_amplification",        dns_amplification_detector,        1, 100, 1, 0.0f, 300 },
        { "ntp_amplification",        ntp_amplification_detector,        1, 100, 1, 0.0f, 300 },
        { "ssdp_reflection",          ssdp_reflection_detector,          1, 100, 1, 0.0f, 300 },
        { "memcached_amplification",  memcached_amplification_detector,  1,  50, 1, 0.0f, 300 },
    };

    int udp_count = (int)(sizeof(udp_defs) / sizeof(udp_defs[0]));
    for (int i = 0; i < udp_count && udp_detector_count < MAX_UDP_DETECTORS; i++) {
        detector_config_t cfg = make_config(
            udp_defs[i].name, udp_defs[i].enabled, udp_defs[i].threshold,
            udp_defs[i].window_seconds, udp_defs[i].completion_ratio,
            udp_defs[i].ban_duration);

        udp_detectors[udp_detector_count] = udp_defs[i].ctor();
        udp_detectors[udp_detector_count].init(&cfg);
        udp_detector_count++;
    }
}

typedef struct {
    char interface[16];
    char config_path[256];
    int  verbose;
    int  quiet;
    int  daemonize;
    int  workers;
    char db_host[128];
    int  db_port;
    char db_user[64];
    char db_pass[128];
    char db_name[64];
} config_t;

static void print_usage(const char *prog)
{
    printf("Usage: %s [OPTIONS]\n"
           "\n"
           "Options:\n"
           "  -i, --interface <name>   Network interface to capture on (default: eno1)\n"
           "  -c, --config <path>      Path to thresholds config file\n"
           "  -v, --verbose            Print every TCP segment (not just anomalies)\n"
           "  -q, --quiet              Quiet mode (suppress stdout, only write to log)\n"
           "  -d, --daemon             Run as a background daemon\n"
           "  -w, --workers <n>        Number of worker threads (default: %d)\n"
           "  -h, --help               Show this message\n"
           "\n"
           "Database (env vars):\n"
           "  TCPWATCH_DB_HOST         MySQL host    (default: db)\n"
           "  TCPWATCH_DB_PORT         MySQL port    (default: 3306)\n"
           "  TCPWATCH_DB_USER         MySQL user    (default: root)\n"
           "  TCPWATCH_DB_PASS         MySQL pass    (default: rootpassword)\n"
           "  TCPWATCH_DB_NAME         MySQL db name (default: tcpwatch_db)\n",
           prog, WORKER_DEFAULT_COUNT);
}

/* Copy env var into dst (with fallback default).  Always NUL-terminates. */
static void env_str(char *dst, size_t dst_size, const char *var, const char *def)
{
    const char *val = getenv(var);
    if (!val || val[0] == '\0') val = def;
    strncpy(dst, val, dst_size - 1);
    dst[dst_size - 1] = '\0';
}

static config_t parse_args(int argc, char *argv[])
{
    config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    strncpy(cfg.interface, "eno1", sizeof(cfg.interface) - 1);
    cfg.workers = WORKER_DEFAULT_COUNT;

    /* Database defaults from environment (container-friendly). */
    env_str(cfg.db_host, sizeof(cfg.db_host), "TCPWATCH_DB_HOST", "db");
    env_str(cfg.db_user, sizeof(cfg.db_user), "TCPWATCH_DB_USER", "root");
    env_str(cfg.db_pass, sizeof(cfg.db_pass), "TCPWATCH_DB_PASS", "rootpassword");
    env_str(cfg.db_name, sizeof(cfg.db_name), "TCPWATCH_DB_NAME", "tcpwatch_db");
    {
        const char *port_str = getenv("TCPWATCH_DB_PORT");
        cfg.db_port = (port_str && port_str[0]) ? atoi(port_str) : 3306;
    }

    static const struct option long_opts[] = {
        {"interface", required_argument, NULL, 'i'},
        {"config",    required_argument, NULL, 'c'},
        {"verbose",   no_argument,       NULL, 'v'},
        {"quiet",     no_argument,       NULL, 'q'},
        {"daemon",    no_argument,       NULL, 'd'},
        {"workers",   required_argument, NULL, 'w'},
        {"help",      no_argument,       NULL, 'h'},
        {NULL,        0,                 NULL,  0 }
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "i:c:vqdw:h", long_opts, NULL)) != -1) {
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
            case 'q': cfg.quiet = 1; break;
            case 'd': cfg.daemonize = 1; break;
            case 'w':
                cfg.workers = atoi(optarg);
                if (cfg.workers < 1) cfg.workers = 1;
                if (cfg.workers > 32) cfg.workers = 32;
                break;
            case 'h': print_usage(argv[0]); exit(EXIT_SUCCESS);
            default:  print_usage(argv[0]); exit(EXIT_FAILURE);
        }
    }

    return cfg;
}

/* ------------------------------------------------------------------ */
/*  Daemonization — standard POSIX double-fork approach               */
/* ------------------------------------------------------------------ */

/*
 * daemonize() detaches the process from the controlling terminal so it
 * can run as a background service.
 *
 * Steps:
 *   1. fork()    — parent exits, child continues in background.
 *   2. setsid()  — create a new session so the child is no longer
 *                  associated with the original terminal.
 *   3. fork()    — second fork ensures the daemon cannot reacquire a
 *                  controlling terminal (it is no longer a session leader).
 *   4. chdir()   — change to "/" so the daemon does not hold any
 *                  directory mount busy.
 *   5. Redirect stdin/stdout/stderr to /dev/null so stray writes do
 *      not fail and no terminal I/O is attempted.
 *
 * Returns 0 on success, -1 on error.
 */
static int daemonize_process(void)
{
    pid_t pid;

    /* First fork: parent exits, child runs in the background. */
    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "tcpwatch: fork failed: %s\n", strerror(errno));
        return -1;
    }
    if (pid > 0)
        _exit(EXIT_SUCCESS);   /* parent exits immediately */

    /* Create a new session — detach from the controlling terminal. */
    if (setsid() < 0) {
        fprintf(stderr, "tcpwatch: setsid failed: %s\n", strerror(errno));
        return -1;
    }

    /* Second fork: ensure the daemon can never reacquire a terminal. */
    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "tcpwatch: second fork failed: %s\n", strerror(errno));
        return -1;
    }
    if (pid > 0)
        _exit(EXIT_SUCCESS);   /* intermediate parent exits */

    /* Set restrictive file-creation mask. */
    umask(0027);

    /* Release any directory we might be holding. */
    if (chdir("/") < 0) {
        fprintf(stderr, "tcpwatch: chdir(\"/\") failed: %s\n", strerror(errno));
        return -1;
    }

    /* Redirect stdin, stdout, stderr to /dev/null. */
    int devnull = open("/dev/null", O_RDWR);
    if (devnull < 0) {
        fprintf(stderr, "tcpwatch: open /dev/null failed: %s\n", strerror(errno));
        return -1;
    }

    dup2(devnull, STDIN_FILENO);
    dup2(devnull, STDOUT_FILENO);
    dup2(devnull, STDERR_FILENO);

    if (devnull > STDERR_FILENO)
        close(devnull);

    return 0;
}

/* ------------------------------------------------------------------ */
/*  Producer callback — pushes raw frames into the ring buffer        */
/* ------------------------------------------------------------------ */

static void on_frame(const uint8_t *data, size_t len, void *user)
{
    ring_buffer_t *ring = (ring_buffer_t *)user;
    ring_push(ring, data, len);
}

/* ------------------------------------------------------------------ */
/*  main                                                              */
/* ------------------------------------------------------------------ */

int main(int argc, char *argv[])
{
    config_t cfg = parse_args(argc, argv);

    /* -v and -q are mutually exclusive; -q wins if both are set. */
    if (cfg.quiet)
        cfg.verbose = 0;

    /* Daemonize early — before opening sockets or spawning threads.
       After this call stdin/stdout/stderr are /dev/null, so all user-
       visible output must go through the log file. */
    if (cfg.daemonize) {
        if (daemonize_process() < 0) {
            fprintf(stderr, "[tcpwatch] daemonization failed\n");
            return EXIT_FAILURE;
        }
        cfg.quiet = 1;   /* stdout is /dev/null after daemonizing */
    }

    install_signal_handlers();

    if (log_open(cfg.interface) < 0) {
        if (!cfg.quiet)
            fprintf(stderr, "[tcpwatch] warning: logging disabled\n");
    }

    if (!cfg.quiet) {
        printf("[tcpwatch] starting on interface: %s\n", cfg.interface);
        printf("[tcpwatch] worker threads: %d\n", cfg.workers);
        printf("[tcpwatch] ring buffer capacity: %d frames\n", RING_CAPACITY);
        printf("[tcpwatch] press Ctrl+C to stop\n");
    }

    log_write("tcpwatch started on interface: %s  workers=%d  daemon=%d",
              cfg.interface, cfg.workers, cfg.daemonize);

    if (cfg.config_path[0] != '\0') {
        if (config_load(cfg.config_path) < 0) {
            if (!cfg.quiet)
                fprintf(stderr, "[tcpwatch] warning: could not load config, using defaults\n");
            log_write("warning: could not load config '%s', using defaults",
                      cfg.config_path);
        } else {
            if (!cfg.quiet)
                printf("[tcpwatch] loaded config: %s\n", cfg.config_path);
        }
    }

    /* Connect to MySQL (non-fatal — sensor continues with file-only logging). */
    db_config_t db_cfg = {
        .host     = cfg.db_host,
        .port     = (unsigned)cfg.db_port,
        .user     = cfg.db_user,
        .password = cfg.db_pass,
        .database = cfg.db_name,
    };
    int db_ok = (db_init(&db_cfg) == 0);

    uint64_t session_id = 0;
    if (db_ok) {
        char hostname[64] = {0};
        gethostname(hostname, sizeof(hostname) - 1);
        session_id = db_session_start(hostname, cfg.interface, cfg.workers);
        if (!cfg.quiet)
            printf("[tcpwatch] database connected, session #%lu\n",
                   (unsigned long)session_id);
        log_write("database connected, session #%lu", (unsigned long)session_id);
    } else {
        if (!cfg.quiet)
            fprintf(stderr, "[tcpwatch] warning: database unavailable, "
                    "logging to files only\n");
        log_write("warning: database unavailable, logging to files only");
    }

    ap_init();
    register_detectors();

    /* Initialise the ring buffer shared between producer and consumers. */
    ring_buffer_t ring;
    if (ring_init(&ring) < 0) {
        log_write("failed to allocate ring buffer");
        if (!cfg.quiet)
            fprintf(stderr, "[tcpwatch] failed to allocate ring buffer\n");
        return EXIT_FAILURE;
    }

    /* Start worker (consumer) threads. */
    worker_pool_t pool;
    if (worker_pool_start(&pool, &ring, detectors, detector_count,
                          udp_detectors, udp_detector_count,
                          cfg.verbose, cfg.workers, g_logfile) < 0) {
        log_write("failed to start worker pool");
        if (!cfg.quiet)
            fprintf(stderr, "[tcpwatch] failed to start worker pool\n");
        ring_destroy(&ring);
        return EXIT_FAILURE;
    }

    /* Open raw socket and run the capture loop (producer).
       This blocks until g_running becomes 0 (signal). */
    capture_t cap;
    if (capture_init(&cap, cfg.interface) < 0) {
        ring_shutdown(&ring);
        worker_pool_stop(&pool);
        ring_destroy(&ring);
        return EXIT_FAILURE;
    }

    capture_loop(&cap, &g_running, on_frame, &ring);

    /* Capture loop exited — begin orderly shutdown. */
    capture_destroy(&cap);

    /* Tell workers there will be no more frames, then wait for them. */
    ring_shutdown(&ring);
    worker_pool_stop(&pool);

    /* [M1] Save counters before destroying the ring buffer. */
    uint64_t saved_drops = (uint64_t)ring.drops;

    if (saved_drops > 0) {
        if (!cfg.quiet)
            printf("[tcpwatch] ring buffer dropped %u frame(s) during capture\n",
                   ring.drops);
        log_write("ring buffer dropped %u frame(s)", ring.drops);
    }

    ring_destroy(&ring);

    ap_dump_all();
    ap_cleanup();

    for (int i = 0; i < detector_count; i++) {
        detectors[i].cleanup();
    }
    for (int i = 0; i < udp_detector_count; i++) {
        udp_detectors[i].cleanup();
    }

    config_free();

    /* Finalise the database session and disconnect. */
    if (db_ok && session_id > 0) {
        db_session_stop(session_id, 0 /* TODO: wire frame counters */,
                        saved_drops, 0);
    }
    db_close();

    log_write("tcpwatch stopped cleanly");
    log_close();

    if (!cfg.quiet)
        printf("\n[tcpwatch] stopped cleanly\n");
    return EXIT_SUCCESS;
}
