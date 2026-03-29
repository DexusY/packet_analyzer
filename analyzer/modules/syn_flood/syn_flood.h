#ifndef TCPWATCH_SYN_FLOOD_H
#define TCPWATCH_SYN_FLOOD_H

#include "../detector.h"

/* Returns a detector_t filled with syn_flood function pointers.
   Call init() on the returned struct before use. */
detector_t syn_flood_detector(void);

#endif /* TCPWATCH_SYN_FLOOD_H */
