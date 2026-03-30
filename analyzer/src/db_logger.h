#ifndef TCPWATCH_DB_LOGGER_H
#define TCPWATCH_DB_LOGGER_H

#include "../modules/detector.h"
#include "parser.h"
#include <stdint.h>

/*
 * db_logger — MySQL database logging module for tcpwatch.
 *
 * Thread safety: all public functions assume the caller holds an external
 * lock (the worker pool's process_lock).  Internally there is no mutex.
 *
 * Lifecycle:
 *   main()        →  db_init()           connect + ensure schema + prepare stmts
 *   worker_entry  →  db_log_alert()      insert alert event (under process_lock)
 *   main()        →  db_session_stop()   update sensor session row
 *   main()        →  db_close()          close stmts + connection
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

/* Returns 1 if the database connection is alive, 0 otherwise. */
int db_is_connected(void);

#endif /* TCPWATCH_DB_LOGGER_H */
