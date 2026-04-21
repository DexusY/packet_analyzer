#include "db_logger.h"
#include "parser.h"

#include <mysql/mysql.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ------------------------------------------------------------------ */
/*  Internal state                                                     */
/* ------------------------------------------------------------------ */

static MYSQL      *g_conn  = NULL;

/* Prepared statements — one per DML operation. */
static MYSQL_STMT *g_stmt_upsert_profile     = NULL;
static MYSQL_STMT *g_stmt_insert_event       = NULL;
static MYSQL_STMT *g_stmt_session_start      = NULL;
static MYSQL_STMT *g_stmt_session_stop       = NULL;
static MYSQL_STMT *g_stmt_get_profile        = NULL;   /* [H1] pre-prepared */
static MYSQL_STMT *g_stmt_load_config        = NULL;
static MYSQL_STMT *g_stmt_flush_profile_meta = NULL;

/* Saved config for re-prepare after reconnect [M3]. */
static db_config_t g_saved_cfg;

/* ------------------------------------------------------------------ */
/*  Async write queue — workers enqueue, writer thread drains          */
/* ------------------------------------------------------------------ */

#define DB_QUEUE_CAPACITY 1024   /* must be a power of 2 */
#define DB_QUEUE_MASK     (DB_QUEUE_CAPACITY - 1)

typedef struct {
    alert_t       alert;
    tcp_segment_t seg;
} db_alert_entry_t;

static struct {
    db_alert_entry_t entries[DB_QUEUE_CAPACITY];
    uint32_t         head;       /* producer write index */
    uint32_t         tail;       /* consumer read index  */
    uint32_t         count;
    pthread_mutex_t  lock;
    pthread_cond_t   not_empty;
    int              shutdown;
} g_queue;

static pthread_t g_writer_thread;
static int       g_writer_running = 0;

/* In-process cache: attack type name -> id.
   Populated once during db_init() from the attack_types table. */
#define AT_CACHE_SIZE 32

typedef struct {
    char     name[64];
    uint32_t id;
} at_cache_entry_t;

static at_cache_entry_t g_at_cache[AT_CACHE_SIZE];
static int              g_at_count = 0;

/* ------------------------------------------------------------------ */
/*  Helpers                                                            */
/* ------------------------------------------------------------------ */

static void db_perror(const char *context)
{
    if (!g_conn) {
        fprintf(stderr, "[db_logger] %s: (no connection)\n", context);
        return;
    }
    fprintf(stderr, "[db_logger] %s: %s\n", context, mysql_error(g_conn));
}

static void db_stmt_perror(const char *context, MYSQL_STMT *stmt)
{
    fprintf(stderr, "[db_logger] %s: %s\n", context, mysql_stmt_error(stmt));
}

/* ------------------------------------------------------------------ */
/*  Prepared statement management                                      */
/* ------------------------------------------------------------------ */

static MYSQL_STMT *prepare(const char *sql)
{
    MYSQL_STMT *stmt = mysql_stmt_init(g_conn);
    if (!stmt) {
        db_perror("mysql_stmt_init");
        return NULL;
    }
    if (mysql_stmt_prepare(stmt, sql, (unsigned long)strlen(sql)) != 0) {
        db_stmt_perror("mysql_stmt_prepare", stmt);
        mysql_stmt_close(stmt);
        return NULL;
    }
    return stmt;
}

static void close_stmts(void)
{
    if (g_stmt_upsert_profile)     { mysql_stmt_close(g_stmt_upsert_profile);     g_stmt_upsert_profile     = NULL; }
    if (g_stmt_insert_event)       { mysql_stmt_close(g_stmt_insert_event);       g_stmt_insert_event       = NULL; }
    if (g_stmt_session_start)      { mysql_stmt_close(g_stmt_session_start);      g_stmt_session_start      = NULL; }
    if (g_stmt_session_stop)       { mysql_stmt_close(g_stmt_session_stop);       g_stmt_session_stop       = NULL; }
    if (g_stmt_get_profile)        { mysql_stmt_close(g_stmt_get_profile);        g_stmt_get_profile        = NULL; }
    if (g_stmt_load_config)        { mysql_stmt_close(g_stmt_load_config);        g_stmt_load_config        = NULL; }
    if (g_stmt_flush_profile_meta) { mysql_stmt_close(g_stmt_flush_profile_meta); g_stmt_flush_profile_meta = NULL; }
}

static int prepare_all(void)
{
    /* Upsert attacker profile -- insert or bump counters. */
    g_stmt_upsert_profile = prepare(
        "INSERT INTO attacker_profiles"
        " (source_ip, attack_type_id, os_guess, ip_class, alert_count)"
        " VALUES (?, ?, ?, ?, 1)"
        " ON DUPLICATE KEY UPDATE"
        "   alert_count = alert_count + 1,"
        "   last_seen   = CURRENT_TIMESTAMP,"
        "   os_guess    = VALUES(os_guess),"
        "   ip_class    = VALUES(ip_class)");
    if (!g_stmt_upsert_profile) return -1;

    /* [H1] Pre-prepared profile id lookup for the ON DUPLICATE KEY path. */
    g_stmt_get_profile = prepare(
        "SELECT id FROM attacker_profiles"
        " WHERE source_ip = ? AND attack_type_id = ?");
    if (!g_stmt_get_profile) return -1;

    /* Insert a single alert event. */
    g_stmt_insert_event = prepare(
        "INSERT INTO attack_events"
        " (attacker_profile_id, alert_level, dst_ip, dst_port, description)"
        " VALUES (?, ?, ?, ?, ?)");
    if (!g_stmt_insert_event) return -1;

    /* Sensor session start. */
    g_stmt_session_start = prepare(
        "INSERT INTO sensor_sessions"
        " (sensor_host, interface_name, worker_count)"
        " VALUES (?, ?, ?)");
    if (!g_stmt_session_start) return -1;

    /* Sensor session stop. */
    g_stmt_session_stop = prepare(
        "UPDATE sensor_sessions SET"
        " stopped_at     = CURRENT_TIMESTAMP,"
        " total_frames   = ?,"
        " dropped_frames = ?,"
        " total_alerts   = ?"
        " WHERE id = ?");
    if (!g_stmt_session_stop) return -1;

    /* Load per-detector threshold config from DB.
       Returns one row (or none) for a given attack_type_id. */
    g_stmt_load_config = prepare(
        "SELECT is_enabled, threshold, window_seconds,"
        "       completion_ratio, ban_duration_seconds"
        " FROM attack_config"
        " WHERE attack_type_id = ?");
    if (!g_stmt_load_config) return -1;

    /* Update rdns and packet_count for all rows of a given source_ip.
       Called once per attacker on clean shutdown, after rdns resolution. */
    g_stmt_flush_profile_meta = prepare(
        "UPDATE attacker_profiles"
        " SET rdns = ?, packet_count = ?"
        " WHERE source_ip = ?");
    if (!g_stmt_flush_profile_meta) return -1;

    return 0;
}

/* ------------------------------------------------------------------ */
/*  Reconnect with re-prepare [M3]                                     */
/* ------------------------------------------------------------------ */

/* Check if the connection is alive.  If it dropped and auto-reconnect
   recovered it, re-prepare all statements (they are invalidated by the
   server on reconnect).  Returns 0 on success, -1 on failure. */
static int db_ensure_connection(void)
{
    if (!g_conn) return -1;

    unsigned long old_thread = mysql_thread_id(g_conn);

    if (mysql_ping(g_conn) != 0) {
        db_perror("mysql_ping failed");
        return -1;
    }

    /* If the thread id changed, the client library reconnected
       transparently.  All prepared statements are now invalid. */
    if (mysql_thread_id(g_conn) != old_thread) {
        fprintf(stderr, "[db_logger] connection was re-established, "
                "re-preparing statements\n");
        close_stmts();
        if (prepare_all() < 0) return -1;
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/*  Schema seeding                                                     */
/* ------------------------------------------------------------------ */

static int seed_attack_types(void)
{
    static const struct { const char *name; const char *category; } types[] = {
        { "syn_flood",               "flood"         },
        { "port_scan",               "scan"          },
        { "fin_scan",                "scan"          },
        { "xmas_scan",               "scan"          },
        { "ack_scan",                "scan"          },
        { "synack_flood",            "flood"         },
        { "ack_flood",               "flood"         },
        { "rst_injection",           "injection"     },
        { "fin_injection",           "injection"     },
        { "session_hijack",          "hijack"        },
        { "sockstress",              "flood"         },
        { "udp_flood",               "flood"         },
        { "udp_port_scan",           "scan"          },
        { "dns_amplification",       "amplification" },
        { "ntp_amplification",       "amplification" },
        { "ssdp_reflection",         "amplification" },
        { "memcached_amplification", "amplification" },
    };

    int count = (int)(sizeof(types) / sizeof(types[0]));
    for (int i = 0; i < count; i++) {
        char query[256];
        snprintf(query, sizeof(query),
                 "INSERT IGNORE INTO attack_types (name, category) VALUES ('%s', '%s')",
                 types[i].name, types[i].category);

        if (mysql_real_query(g_conn, query, (unsigned long)strlen(query)) != 0) {
            db_perror("seed_attack_types INSERT");
            return -1;
        }
    }

    /* Load all rows into cache. */
    const char *sel = "SELECT id, name FROM attack_types";
    if (mysql_real_query(g_conn, sel, (unsigned long)strlen(sel)) != 0) {
        db_perror("seed_attack_types SELECT");
        return -1;
    }

    MYSQL_RES *res = mysql_store_result(g_conn);
    if (!res) {
        db_perror("seed_attack_types store_result");
        return -1;
    }

    g_at_count = 0;
    memset(g_at_cache, 0, sizeof(g_at_cache));

    MYSQL_ROW row;
    while ((row = mysql_fetch_row(res)) && g_at_count < AT_CACHE_SIZE) {
        g_at_cache[g_at_count].id = (uint32_t)strtoul(row[0], NULL, 10);
        strncpy(g_at_cache[g_at_count].name, row[1],
                sizeof(g_at_cache[g_at_count].name) - 1);
        g_at_cache[g_at_count].name[sizeof(g_at_cache[g_at_count].name) - 1] = '\0';
        g_at_count++;
    }

    mysql_free_result(res);
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Profile id lookup helper [H1 — uses pre-prepared statement]        */
/* ------------------------------------------------------------------ */

static uint64_t get_profile_id(const char *src_ip, uint32_t attack_type_id)
{
    /* Fast path: INSERT succeeded, id is available directly. */
    uint64_t id = (uint64_t)mysql_stmt_insert_id(g_stmt_upsert_profile);
    if (id > 0) return id;

    /* ON DUPLICATE KEY UPDATE path — use pre-prepared SELECT. */
    if (!g_stmt_get_profile) return 0;

    MYSQL_BIND p[2];
    memset(p, 0, sizeof(p));

    unsigned long ip_len = (unsigned long)strlen(src_ip);
    p[0].buffer_type   = MYSQL_TYPE_STRING;
    p[0].buffer        = (void *)src_ip;
    p[0].buffer_length = (unsigned long)(ip_len + 1);
    p[0].length        = &ip_len;

    p[1].buffer_type = MYSQL_TYPE_LONG;
    p[1].buffer      = &attack_type_id;
    p[1].is_unsigned = 1;

    if (mysql_stmt_bind_param(g_stmt_get_profile, p) != 0 ||
        mysql_stmt_execute(g_stmt_get_profile) != 0) {
        db_stmt_perror("get_profile_id execute", g_stmt_get_profile);
        return 0;
    }

    MYSQL_BIND rbind[1];
    memset(rbind, 0, sizeof(rbind));
    uint64_t row_id = 0;
    rbind[0].buffer_type = MYSQL_TYPE_LONGLONG;
    rbind[0].buffer      = &row_id;
    rbind[0].is_unsigned = 1;

    if (mysql_stmt_bind_result(g_stmt_get_profile, rbind) != 0 ||
        mysql_stmt_fetch(g_stmt_get_profile) != 0) {
        db_stmt_perror("get_profile_id fetch", g_stmt_get_profile);
        mysql_stmt_free_result(g_stmt_get_profile);
        return 0;
    }

    mysql_stmt_free_result(g_stmt_get_profile);
    return row_id;
}

/* ------------------------------------------------------------------ */
/* forward declaration — defined later in this file */
static void *db_writer_loop(void *arg);

/*  Public API                                                         */
/* ------------------------------------------------------------------ */

int db_init(const db_config_t *cfg)
{
    if (!cfg) return -1;

    /* Save config for potential re-prepare after reconnect [M3]. */
    g_saved_cfg = *cfg;

    g_conn = mysql_init(NULL);
    if (!g_conn) {
        fprintf(stderr, "[db_logger] mysql_init() failed\n");
        return -1;
    }

    /* Enable automatic reconnect.  [C1] Use unsigned int to avoid
       my_bool portability issues (removed in MySQL 8.0). */
    unsigned int reconnect = 1;
    mysql_options(g_conn, MYSQL_OPT_RECONNECT, &reconnect);

    /* Connection timeout -- don't block the sensor indefinitely. */
    unsigned int timeout = 5;
    mysql_options(g_conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);

    if (!mysql_real_connect(g_conn,
                            cfg->host, cfg->user, cfg->password,
                            cfg->database, cfg->port,
                            NULL, 0)) {
        db_perror("mysql_real_connect");
        mysql_close(g_conn);
        g_conn = NULL;
        return -1;
    }

    /* Force UTF-8 for correct string handling. */
    mysql_set_character_set(g_conn, "utf8mb4");

    if (seed_attack_types() < 0) {
        db_close();
        return -1;
    }

    if (prepare_all() < 0) {
        db_close();
        return -1;
    }

    /* Start the async writer thread. */
    memset(&g_queue, 0, sizeof(g_queue));
    pthread_mutex_init(&g_queue.lock, NULL);
    pthread_cond_init(&g_queue.not_empty, NULL);
    if (pthread_create(&g_writer_thread, NULL, db_writer_loop, NULL) == 0) {
        g_writer_running = 1;
    } else {
        fprintf(stderr, "[db_logger] warning: could not start writer thread, "
                "alerts will be dropped\n");
        pthread_mutex_destroy(&g_queue.lock);
        pthread_cond_destroy(&g_queue.not_empty);
    }

    fprintf(stderr, "[db_logger] connected to %s:%u/%s  (%d attack types cached)\n",
            cfg->host, cfg->port, cfg->database, g_at_count);
    return 0;
}

uint32_t db_attack_type_id(const char *name)
{
    if (!name) return 0;
    for (int i = 0; i < g_at_count; i++) {
        if (strcmp(g_at_cache[i].name, name) == 0)
            return g_at_cache[i].id;
    }
    return 0;
}

uint64_t db_session_start(const char *hostname, const char *interface,
                          int worker_count)
{
    if (!g_conn || !g_stmt_session_start) return 0;

    MYSQL_BIND p[3];
    memset(p, 0, sizeof(p));

    unsigned long host_len = hostname ? (unsigned long)strlen(hostname) : 0;
    p[0].buffer_type   = MYSQL_TYPE_STRING;
    p[0].buffer        = (void *)(hostname ? hostname : "");
    p[0].buffer_length = (unsigned long)(host_len + 1);
    p[0].length        = &host_len;

    unsigned long iface_len = interface ? (unsigned long)strlen(interface) : 0;
    p[1].buffer_type   = MYSQL_TYPE_STRING;
    p[1].buffer        = (void *)(interface ? interface : "");
    p[1].buffer_length = (unsigned long)(iface_len + 1);
    p[1].length        = &iface_len;

    p[2].buffer_type = MYSQL_TYPE_LONG;
    p[2].buffer      = &worker_count;

    if (mysql_stmt_bind_param(g_stmt_session_start, p) != 0) {
        db_stmt_perror("session_start bind", g_stmt_session_start);
        return 0;
    }
    if (mysql_stmt_execute(g_stmt_session_start) != 0) {
        db_stmt_perror("session_start execute", g_stmt_session_start);
        return 0;
    }

    return (uint64_t)mysql_stmt_insert_id(g_stmt_session_start);
}

void db_session_stop(uint64_t session_id, uint64_t total_frames,
                     uint64_t dropped_frames, uint64_t total_alerts)
{
    if (!g_conn || !g_stmt_session_stop || session_id == 0) return;

    MYSQL_BIND p[4];
    memset(p, 0, sizeof(p));

    p[0].buffer_type = MYSQL_TYPE_LONGLONG;
    p[0].buffer      = &total_frames;
    p[0].is_unsigned = 1;

    p[1].buffer_type = MYSQL_TYPE_LONGLONG;
    p[1].buffer      = &dropped_frames;
    p[1].is_unsigned = 1;

    p[2].buffer_type = MYSQL_TYPE_LONGLONG;
    p[2].buffer      = &total_alerts;
    p[2].is_unsigned = 1;

    p[3].buffer_type = MYSQL_TYPE_LONGLONG;
    p[3].buffer      = &session_id;
    p[3].is_unsigned = 1;

    if (mysql_stmt_bind_param(g_stmt_session_stop, p) != 0) {
        db_stmt_perror("session_stop bind", g_stmt_session_stop);
        return;
    }
    if (mysql_stmt_execute(g_stmt_session_stop) != 0) {
        db_stmt_perror("session_stop execute", g_stmt_session_stop);
    }
}

/* Performs the actual MySQL writes — called only from the writer thread. */
static int do_log_alert(const alert_t *alert, const tcp_segment_t *seg)
{
    if (!g_conn || !g_stmt_upsert_profile || !g_stmt_insert_event)
        return -1;
    if (!alert || !seg) return -1;

    /* [M3] Check connection, re-prepare if it was transparently reconnected. */
    if (db_ensure_connection() < 0) return -1;

    uint32_t type_id = db_attack_type_id(alert->module);
    if (type_id == 0) {
        fprintf(stderr, "[db_logger] unknown attack type: %s\n",
                alert->module ? alert->module : "(null)");
        return -1;
    }

    /* --- 1. Upsert attacker profile -------------------------------- */

    char src_str[46];
    parser_ip_to_str(alert->src_ip, src_str, sizeof(src_str));

    /* Simple OS guess from TTL (mirrors attacker_profile.c logic). */
    const char *os_guess = "Unknown";
    if (seg->ttl > 0) {
        if (seg->ttl <= 64)       os_guess = "Linux";
        else if (seg->ttl <= 128) os_guess = "Windows";
        else                      os_guess = "Solaris";
    }

    /* Simple IP class. */
    uint8_t first_octet = (uint8_t)(alert->src_ip >> 24);
    const char *ip_class = "public";
    if (first_octet == 10 ||
        (first_octet == 172 && ((alert->src_ip >> 16) & 0xFF) >= 16 &&
         ((alert->src_ip >> 16) & 0xFF) <= 31) ||
        (first_octet == 192 && ((alert->src_ip >> 16) & 0xFF) == 168))
        ip_class = "private";
    else if (first_octet == 127)
        ip_class = "loopback";

    MYSQL_BIND pp[4];
    memset(pp, 0, sizeof(pp));

    unsigned long src_len = (unsigned long)strlen(src_str);
    pp[0].buffer_type   = MYSQL_TYPE_STRING;
    pp[0].buffer        = src_str;
    pp[0].buffer_length = sizeof(src_str);
    pp[0].length        = &src_len;

    pp[1].buffer_type = MYSQL_TYPE_LONG;
    pp[1].buffer      = &type_id;
    pp[1].is_unsigned = 1;

    unsigned long os_len = (unsigned long)strlen(os_guess);
    pp[2].buffer_type   = MYSQL_TYPE_STRING;
    pp[2].buffer        = (void *)os_guess;
    pp[2].buffer_length = (unsigned long)(os_len + 1);
    pp[2].length        = &os_len;

    unsigned long ipc_len = (unsigned long)strlen(ip_class);
    pp[3].buffer_type   = MYSQL_TYPE_STRING;
    pp[3].buffer        = (void *)ip_class;
    pp[3].buffer_length = (unsigned long)(ipc_len + 1);
    pp[3].length        = &ipc_len;

    if (mysql_stmt_bind_param(g_stmt_upsert_profile, pp) != 0) {
        db_stmt_perror("upsert_profile bind", g_stmt_upsert_profile);
        return -1;
    }
    if (mysql_stmt_execute(g_stmt_upsert_profile) != 0) {
        db_stmt_perror("upsert_profile execute", g_stmt_upsert_profile);
        return -1;
    }

    uint64_t profile_id = get_profile_id(src_str, type_id);
    if (profile_id == 0) {
        fprintf(stderr, "[db_logger] could not resolve profile id for %s/%s\n",
                src_str, alert->module ? alert->module : "(null)");
        return -1;
    }

    /* --- 2. Insert attack event ------------------------------------ */

    char dst_str[46];
    parser_ip_to_str(alert->dst_ip, dst_str, sizeof(dst_str));

    uint8_t  level    = (uint8_t)alert->level;
    uint16_t dst_port = alert->dst_port;

    MYSQL_BIND ep[5];
    memset(ep, 0, sizeof(ep));

    ep[0].buffer_type = MYSQL_TYPE_LONGLONG;
    ep[0].buffer      = &profile_id;
    ep[0].is_unsigned = 1;

    ep[1].buffer_type = MYSQL_TYPE_TINY;
    ep[1].buffer      = &level;
    ep[1].is_unsigned = 1;

    unsigned long dst_len = (unsigned long)strlen(dst_str);
    ep[2].buffer_type   = MYSQL_TYPE_STRING;
    ep[2].buffer        = dst_str;
    ep[2].buffer_length = sizeof(dst_str);
    ep[2].length        = &dst_len;

    ep[3].buffer_type = MYSQL_TYPE_SHORT;
    ep[3].buffer      = &dst_port;
    ep[3].is_unsigned = 1;

    unsigned long desc_len = (unsigned long)strlen(alert->description);
    ep[4].buffer_type   = MYSQL_TYPE_STRING;
    ep[4].buffer        = (void *)alert->description;
    ep[4].buffer_length = (unsigned long)(desc_len + 1);
    ep[4].length        = &desc_len;

    if (mysql_stmt_bind_param(g_stmt_insert_event, ep) != 0) {
        db_stmt_perror("insert_event bind", g_stmt_insert_event);
        return -1;
    }
    if (mysql_stmt_execute(g_stmt_insert_event) != 0) {
        db_stmt_perror("insert_event execute", g_stmt_insert_event);
        return -1;
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/*  DB writer thread                                                   */
/* ------------------------------------------------------------------ */

static void *db_writer_loop(void *arg)
{
    (void)arg;
    mysql_thread_init();

    for (;;) {
        pthread_mutex_lock(&g_queue.lock);

        while (g_queue.count == 0 && !g_queue.shutdown)
            pthread_cond_wait(&g_queue.not_empty, &g_queue.lock);

        /* Exit only when the queue is fully drained AND shutdown is set. */
        if (g_queue.count == 0) {
            pthread_mutex_unlock(&g_queue.lock);
            break;
        }

        db_alert_entry_t e = g_queue.entries[g_queue.tail & DB_QUEUE_MASK];
        g_queue.tail++;
        g_queue.count--;
        pthread_mutex_unlock(&g_queue.lock);

        do_log_alert(&e.alert, &e.seg);
    }

    mysql_thread_end();
    return NULL;
}

/* Public enqueue — non-blocking, safe to call from any worker thread. */
int db_log_alert(const alert_t *alert, const tcp_segment_t *seg)
{
    if (!g_writer_running) return -1;
    if (!alert || !seg)   return -1;

    pthread_mutex_lock(&g_queue.lock);

    if (g_queue.count >= DB_QUEUE_CAPACITY) {
        pthread_mutex_unlock(&g_queue.lock);
        return -1;   /* queue full — drop alert rather than stall capture */
    }

    db_alert_entry_t *slot = &g_queue.entries[g_queue.head & DB_QUEUE_MASK];
    slot->alert = *alert;
    slot->seg   = *seg;
    g_queue.head++;
    g_queue.count++;
    pthread_cond_signal(&g_queue.not_empty);
    pthread_mutex_unlock(&g_queue.lock);
    return 0;
}

int db_load_config(const char *module_name, detector_config_t *out)
{
    if (!g_conn || !g_stmt_load_config) return -1;
    if (!module_name || !out) return -1;

    /* Resolve module name → attack_type_id from in-process cache.
       Returns 0 if the module has never been seeded into attack_types. */
    uint32_t type_id = db_attack_type_id(module_name);
    if (type_id == 0) return 0;

    /* Bind the single input parameter. */
    MYSQL_BIND p[1];
    memset(p, 0, sizeof(p));
    p[0].buffer_type = MYSQL_TYPE_LONG;
    p[0].buffer      = &type_id;
    p[0].is_unsigned = 1;

    if (mysql_stmt_bind_param(g_stmt_load_config, p) != 0) {
        db_stmt_perror("load_config bind_param", g_stmt_load_config);
        return -1;
    }
    if (mysql_stmt_execute(g_stmt_load_config) != 0) {
        db_stmt_perror("load_config execute", g_stmt_load_config);
        return -1;
    }

    /* Bind result columns:
         is_enabled          TINYINT(1)   → int8_t
         threshold           INT UNSIGNED → uint32_t
         window_seconds      INT UNSIGNED → uint32_t
         completion_ratio    DECIMAL(5,4) → double (cast to float after fetch)
         ban_duration_seconds INT UNSIGNED→ uint32_t  */
    int8_t   is_enabled       = 0;
    uint32_t threshold        = 0;
    uint32_t window_seconds   = 0;
    double   completion_ratio = 0.0;
    uint32_t ban_duration     = 0;

    MYSQL_BIND r[5];
    memset(r, 0, sizeof(r));

    r[0].buffer_type = MYSQL_TYPE_TINY;
    r[0].buffer      = &is_enabled;

    r[1].buffer_type = MYSQL_TYPE_LONG;
    r[1].buffer      = &threshold;
    r[1].is_unsigned = 1;

    r[2].buffer_type = MYSQL_TYPE_LONG;
    r[2].buffer      = &window_seconds;
    r[2].is_unsigned = 1;

    r[3].buffer_type = MYSQL_TYPE_DOUBLE;
    r[3].buffer      = &completion_ratio;

    r[4].buffer_type = MYSQL_TYPE_LONG;
    r[4].buffer      = &ban_duration;
    r[4].is_unsigned = 1;

    if (mysql_stmt_bind_result(g_stmt_load_config, r) != 0) {
        db_stmt_perror("load_config bind_result", g_stmt_load_config);
        mysql_stmt_free_result(g_stmt_load_config);
        return -1;
    }

    int rc = mysql_stmt_fetch(g_stmt_load_config);
    mysql_stmt_free_result(g_stmt_load_config);

    if (rc == MYSQL_NO_DATA)
        return 0;   /* no row for this module — .conf / default applies */

    if (rc != 0) {
        db_stmt_perror("load_config fetch", g_stmt_load_config);
        return -1;
    }

    /* Overwrite the caller's config struct with DB values. */
    out->enabled          = (int)is_enabled;
    out->threshold        = threshold;
    out->window_seconds   = window_seconds;
    out->completion_ratio = (float)completion_ratio;
    out->ban_duration     = ban_duration;

    return 1;   /* row found — caller can log this if desired */
}

int db_is_connected(void)
{
    if (!g_conn) return 0;
    return mysql_ping(g_conn) == 0 ? 1 : 0;
}

int db_flush_profile_meta(const char *src_ip, const char *rdns,
                          uint64_t packet_count)
{
    if (!g_conn || !g_stmt_flush_profile_meta) return -1;
    if (!src_ip) return -1;

    if (db_ensure_connection() < 0) return -1;

    const char *rdns_val = (rdns && rdns[0]) ? rdns : "";

    MYSQL_BIND p[3];
    memset(p, 0, sizeof(p));

    unsigned long rdns_len = (unsigned long)strlen(rdns_val);
    p[0].buffer_type   = MYSQL_TYPE_STRING;
    p[0].buffer        = (void *)rdns_val;
    p[0].buffer_length = (unsigned long)(rdns_len + 1);
    p[0].length        = &rdns_len;

    p[1].buffer_type = MYSQL_TYPE_LONGLONG;
    p[1].buffer      = &packet_count;
    p[1].is_unsigned = 1;

    unsigned long ip_len = (unsigned long)strlen(src_ip);
    p[2].buffer_type   = MYSQL_TYPE_STRING;
    p[2].buffer        = (void *)src_ip;
    p[2].buffer_length = (unsigned long)(ip_len + 1);
    p[2].length        = &ip_len;

    if (mysql_stmt_bind_param(g_stmt_flush_profile_meta, p) != 0) {
        db_stmt_perror("flush_profile_meta bind", g_stmt_flush_profile_meta);
        return -1;
    }
    if (mysql_stmt_execute(g_stmt_flush_profile_meta) != 0) {
        db_stmt_perror("flush_profile_meta execute", g_stmt_flush_profile_meta);
        return -1;
    }
    return 0;
}

void db_close(void)
{
    /* Signal the writer thread to drain remaining entries and exit,
       then wait for it before closing prepared statements and the
       connection (the thread still needs both until it exits). */
    if (g_writer_running) {
        pthread_mutex_lock(&g_queue.lock);
        g_queue.shutdown = 1;
        pthread_cond_signal(&g_queue.not_empty);
        pthread_mutex_unlock(&g_queue.lock);

        pthread_join(g_writer_thread, NULL);
        g_writer_running = 0;

        pthread_mutex_destroy(&g_queue.lock);
        pthread_cond_destroy(&g_queue.not_empty);
    }

    close_stmts();

    if (g_conn) {
        mysql_close(g_conn);
        g_conn = NULL;
    }

    g_at_count = 0;
    memset(g_at_cache, 0, sizeof(g_at_cache));
}
