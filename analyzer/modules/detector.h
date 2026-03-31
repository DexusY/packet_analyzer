#ifndef TCPWATCH_DETECTOR_H
#define TCPWATCH_DETECTOR_H

#include "../src/parser.h"
#include <stdint.h>

typedef enum {
    ALERT_INFO,
    ALERT_LOW,
    ALERT_MEDIUM,
    ALERT_HIGH,
    ALERT_CRITICAL
} alert_level_t;

const char *alert_level_str(alert_level_t lvl);

typedef struct {
    alert_level_t level;
    const char   *module;       /* e.g. "syn_flood" — must be a string literal */
    char          description[256];
    uint32_t      src_ip;
    uint32_t      dst_ip;
    uint16_t      dst_port;
} alert_t;

typedef struct {
    int      enabled;
    uint32_t threshold;
    uint32_t window_seconds;
    float    completion_ratio;
    uint32_t ban_duration;      /* seconds, 0 = alert only */
} detector_config_t;

/* Interface every TCP detection module must implement.
   main.c holds an array of these and calls feed() for every TCP segment. */
typedef struct {
    const char *name;
    int   (*init)(const detector_config_t *cfg);
    int   (*feed)(const tcp_segment_t *seg, alert_t *out);  /* 0 = no alert, 1 = alert written */
    void  (*tick)(void);
    void  (*reset)(void);
    void  (*cleanup)(void);
} detector_t;

/* Interface every UDP detection module must implement.
   main.c holds a separate array and calls feed() for every UDP datagram. */
typedef struct {
    const char *name;
    int   (*init)(const detector_config_t *cfg);
    int   (*feed)(const udp_segment_t *seg, alert_t *out);  /* 0 = no alert, 1 = alert written */
    void  (*tick)(void);
    void  (*reset)(void);
    void  (*cleanup)(void);
} udp_detector_t;

#endif /* TCPWATCH_DETECTOR_H */
