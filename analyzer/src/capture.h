#ifndef TCPWATCH_CAPTURE_H
#define TCPWATCH_CAPTURE_H

#include <stdint.h>
#include <stddef.h>
#include <signal.h>

/* Called once per received frame. */
typedef void (*capture_frame_cb)(const uint8_t *data, size_t len, void *user);

typedef struct {
    int  fd;
    char iface[16];     /* IFNAMSIZ */
} capture_t;

/* Open a raw socket on the given interface and enable promiscuous mode.
   Returns 0 on success, -1 on error (message printed to stderr). */
int capture_init(capture_t *cap, const char *interface);

/* Read frames until *running becomes 0 or *reload becomes non-zero,
   calling cb for each frame.  Returns immediately on SIGHUP so the
   caller can reload config and call capture_loop again. */
void capture_loop(capture_t *cap, volatile sig_atomic_t *running,
                  volatile sig_atomic_t *reload,
                  capture_frame_cb cb, void *user);

/* Disable promiscuous mode and close the socket. */
void capture_destroy(capture_t *cap);

#endif /* TCPWATCH_CAPTURE_H */
