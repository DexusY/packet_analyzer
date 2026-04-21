#ifndef TCPWATCH_DB_LOGGER_H
#define TCPWATCH_DB_LOGGER_H

#include "../modules/detector.h"
#include "parser.h"
#include <stdint.h>

/*
 * db_logger — MySQL database logging module for tcpwatch.
 *
 * Thread safety: db_log_alert() is safe to call from any thread concurrently.
 * It enqueues the alert into a bounded lock-protected queue and returns
 * immediately without touching MySQL.  A dedicated writer thread drains the
 * queue and performs all MySQL I/O.  All other public functions (db_init,
 * db_session_start/stop, db_close, db_load_config) must be called only from
 * the main thread (before workers start or after they stop).
 *
 * Lifecycle:
 *   main()        →  db_init()           connect + prepare stmts + start writer thread
 *   worker_entry  →  db_log_alert()      enqueue alert (non-blocking, lock-free fast path)
 *   main()        →  db_session_stop()   update sensor session row
 *   main()        →  db_close()          drain queue + join writer thread + close connection
 */

/* Database connection parameters. */
typedef struct {
    const char *host;
    unsigned    port;
    const char *user;
    const char *password;
    const char *database;
} db_config_t;

/* Initialise the MySQL connection, ensure all tables exist, seed
   attack_types rows, and prepare all statements.
   Returns 0 on success, -1 on error (message printed to stderr). */
int db_init(const db_config_t *cfg);

/* Record the start of a sensor session.  Returns the session row id
   (> 0) on success, 0 on error. */
uint64_t db_session_start(const char *hostname, const char *interface,
                          int worker_count);

/* Update the session row on clean shutdown with final counters. */
void db_session_stop(uint64_t session_id, uint64_t total_frames,
                     uint64_t dropped_frames, uint64_t total_alerts);

/* Resolve an attack type name to its id (cached in-process).
   Returns the id (>0) or 0 if the name is unknown. */
uint32_t db_attack_type_id(const char *name);

/* Insert an alert event into attack_events, upserting the
   attacker_profiles row as needed.  Returns 0 on success, -1 on error. */
int db_log_alert(const alert_t *alert, const tcp_segment_t *seg);

/* Close prepared statements and the MySQL connection.  Safe to call
   even if db_init() was never called or failed. */
void db_close(void);

/*
 * Load per-detector threshold config from the attack_config table.
 *
 * Looks up module_name in the in-process attack_type cache, then queries
 * attack_config for a matching row and overwrites *out with the DB values.
 *
 * Return values:
 *   1  — row found, *out updated  (DB overrides file/default)
 *   0  — no row for this module   (file/default values stay unchanged)
 *  -1  — DB error or not connected (file/default values stay unchanged)
 *
 * Called from make_config() in main.c as the final (highest-priority) overlay
 * after compiled-in defaults and .conf file values have been applied.
 */
int db_load_config(const char *module_name, detector_config_t *out);

/* Returns 1 if the database connection is alive, 0 otherwise. */
int db_is_connected(void);

/*
 * Update attacker_profiles rows for src_ip with resolved rdns and total
 * packet_count.  Must be called from the main thread only (after workers
 * have stopped).  Safe to call when DB is unavailable — returns -1 silently.
 */
int db_flush_profile_meta(const char *src_ip, const char *rdns,
                          uint64_t packet_count);

#endif /* TCPWATCH_DB_LOGGER_H */
