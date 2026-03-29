#ifndef TCPWATCH_ATTACKER_PROFILE_H
#define TCPWATCH_ATTACKER_PROFILE_H

#include "parser.h"
#include "../modules/detector.h"
#include <stdint.h>
#include <time.h>

#define AP_MAX_PROFILES      512
#define AP_MAX_TARGETS        32   /* tracked targeted ports per attacker */
#define AP_MAX_ATTACK_TYPES    8   /* tracked attack type names */

typedef struct {
    uint16_t    port;
    const char *service;    /* human-readable service name */
    uint32_t    hit_count;
} target_entry_t;

typedef struct {
    const char *name;       /* e.g. "syn_flood" */
    uint32_t    count;
    time_t      first_seen;
    time_t      last_seen;
} attack_type_entry_t;

typedef struct {
    uint32_t src_ip;
    int      occupied;

    /* OS fingerprint */
    uint8_t  ttl_observed;       /* raw TTL from packet */
    uint8_t  ttl_initial;        /* estimated initial TTL (64/128/255) */
    uint16_t window_size;        /* from first SYN or first alert packet */
    char     os_guess[32];       /* e.g. "Linux", "Windows", "Unknown" */

    /* IP classification */
    char     ip_class[32];       /* "private", "public", "loopback", "reserved" */

    /* Reverse DNS (resolved at dump time to avoid blocking the capture path) */
    char     rdns[256];

    /* Timeline */
    time_t   first_seen;
    time_t   last_seen;
    uint32_t total_alerts;
    uint32_t total_packets;      /* all packets from this IP, not just alerts */

    /* Attack types */
    attack_type_entry_t attack_types[AP_MAX_ATTACK_TYPES];
    int                 attack_type_count;

    /* Targeted services */
    target_entry_t targets[AP_MAX_TARGETS];
    int            target_count;

    /* Alert severity distribution */
    uint32_t severity_counts[5]; /* ALERT_INFO..ALERT_CRITICAL */
} attacker_profile_t;

/* Initialize the profiling subsystem. */
void ap_init(void);

/* Feed every parsed segment to build packet counters + OS fingerprint data. */
void ap_feed_packet(const tcp_segment_t *seg);

/* Record an alert against the source IP. */
void ap_record_alert(const alert_t *alert, const tcp_segment_t *seg);

/* Write all profiles to logs/ip/<address>.profile files.
   Called on shutdown or periodically. */
void ap_dump_all(void);

/* Cleanup. */
void ap_cleanup(void);

#endif /* TCPWATCH_ATTACKER_PROFILE_H */
