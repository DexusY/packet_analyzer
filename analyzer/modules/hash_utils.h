#ifndef TCPWATCH_HASH_UTILS_H
#define TCPWATCH_HASH_UTILS_H

#include <stdint.h>

/*
 * Shared hash functions and port-set utilities used by multiple detectors.
 * All functions are static inline to avoid linker collisions when included
 * from separate translation units.
 */

/* Hash a single IPv4 address (host order). */
static inline uint32_t ip_hash(uint32_t ip)
{
    ip = ((ip >> 16) ^ ip) * 0x45d9f3b;
    ip = ((ip >> 16) ^ ip) * 0x45d9f3b;
    ip =  (ip >> 16) ^ ip;
    return ip;
}

/* Hash a 3-tuple flow key (src IP, dst IP, dst port). */
static inline uint32_t flow_hash(uint32_t src, uint32_t dst, uint16_t port)
{
    uint64_t v = ((uint64_t)src * 2654435761ULL) ^
                 ((uint64_t)dst * 40499ULL) ^
                 ((uint64_t)port * 65537ULL);
    v = (v ^ (v >> 16)) * 0x45d9f3b;
    v =  v ^ (v >> 16);
    return (uint32_t)v;
}

/* Hash a full 4-tuple flow key (src IP, src port, dst IP, dst port).
   Use this when the source port is part of the connection identity. */
static inline uint32_t flow_hash4(uint32_t src_ip, uint16_t src_port,
                                   uint32_t dst_ip, uint16_t dst_port)
{
    uint64_t v = ((uint64_t)src_ip   * 2654435761ULL) ^
                 ((uint64_t)src_port * 40499ULL)       ^
                 ((uint64_t)dst_ip   * 2246822519ULL)  ^
                 ((uint64_t)dst_port * 65537ULL);
    v = (v ^ (v >> 16)) * 0x45d9f3bULL;
    v = (v ^ (v >> 16)) * 0x45d9f3bULL;
    v =  v ^ (v >> 16);
    return (uint32_t)v;
}

/* Add a port to a 65536-bit bitset; increment *unique if not already set. */
static inline void port_set_add(uint8_t *set, uint16_t port, uint32_t *unique)
{
    uint32_t byte_idx = port / 8;
    uint8_t  bit_mask = (uint8_t)(1u << (port % 8));

    if (!(set[byte_idx] & bit_mask)) {
        set[byte_idx] |= bit_mask;
        (*unique)++;
    }
}

#endif /* TCPWATCH_HASH_UTILS_H */
