#ifndef TCPWATCH_WORKER_POOL_H
#define TCPWATCH_WORKER_POOL_H

#include "ring_buffer.h"
#include "../modules/detector.h"
#include <pthread.h>
#include <stdio.h>
#include <time.h>

#define WORKER_DEFAULT_COUNT 4

/* Shared context visible to every worker thread. */
typedef struct {
    ring_buffer_t  *ring;
    detector_t     *detectors;
    int             detector_count;
    udp_detector_t *udp_detectors;
    int             udp_detector_count;
    int             verbose;

    /* Serialises detector feed/tick and attacker-profile updates.
       Parsing happens outside this lock so workers can parse in parallel. */
    pthread_mutex_t process_lock;

    /* Serialises log-file writes (printf is thread-safe on glibc but
       log_write uses fprintf+fflush on a shared FILE*). */
    pthread_mutex_t log_lock;

    /* Tick bookkeeping — protected by process_lock. */
    time_t          last_tick;

    /* Log-file pointer (owned by main.c, workers only write through it). */
    FILE           *logfile;
} worker_ctx_t;

typedef struct {
    pthread_t   *threads;
    int          count;
    worker_ctx_t ctx;
} worker_pool_t;

/* Spawn `num_workers` consumer threads.  Returns 0 on success, -1 on error. */
int  worker_pool_start(worker_pool_t *pool, ring_buffer_t *ring,
                       detector_t *detectors, int detector_count,
                       udp_detector_t *udp_detectors, int udp_detector_count,
                       int verbose, int num_workers, FILE *logfile);

/* Join all worker threads and destroy synchronisation primitives.
   Call ring_shutdown() *before* this so that blocked workers wake up. */
void worker_pool_stop(worker_pool_t *pool);

#endif /* TCPWATCH_WORKER_POOL_H */
