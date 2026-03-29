#ifndef TCPWATCH_PORT_SCAN_H
#define TCPWATCH_PORT_SCAN_H

#include "../detector.h"

/* Returns a detector_t filled with port_scan function pointers.
   Call init() on the returned struct before use. */
detector_t port_scan_detector(void);

#endif /* TCPWATCH_PORT_SCAN_H */
