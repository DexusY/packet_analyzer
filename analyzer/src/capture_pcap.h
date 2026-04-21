#ifndef TCPWATCH_CAPTURE_PCAP_H
#define TCPWATCH_CAPTURE_PCAP_H

#include "capture.h"
#include <signal.h>

#ifdef HAVE_PCAP
#include <pcap.h>
typedef struct { pcap_t *handle; } capture_pcap_t;
#else
typedef struct { void *handle; } capture_pcap_t;
#endif

/* Open a pcap file for offline replay.  Only DLT_EN10MB (Ethernet) is
   supported since the parser expects raw Ethernet frames.
   Returns 0 on success, -1 on error. */
int capture_pcap_init(capture_pcap_t *cap, const char *filepath);

/* Feed all frames from the pcap file through cb until EOF or *running==0. */
void capture_pcap_loop(capture_pcap_t *cap, volatile sig_atomic_t *running,
                       capture_frame_cb cb, void *user);

/* Close the pcap handle. */
void capture_pcap_destroy(capture_pcap_t *cap);

#endif /* TCPWATCH_CAPTURE_PCAP_H */
