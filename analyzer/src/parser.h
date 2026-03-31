#ifndef TCPWATCH_PARSER_H
#define TCPWATCH_PARSER_H

#include <stdint.h>
#include <stddef.h>

/* Ethernet II header — 14 bytes. */
typedef struct {
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t ether_type;    /* 0x0800 = IPv4, 0x86DD = IPv6 */
} __attribute__((packed)) ether_header_t;

#define ETHERTYPE_IPV4 0x0800

/* IPv4 header — minimum 20 bytes.
   version_ihl: upper nibble = version, lower nibble = header length in 32-bit words. */
typedef struct {
    uint8_t  version_ihl;
    uint8_t  dscp_ecn;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_frag;
    uint8_t  ttl;
    uint8_t  protocol;      /* 6 = TCP, 17 = UDP, 1 = ICMP */
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
} __attribute__((packed)) ipv4_header_t;

/* TCP header — minimum 20 bytes.
   data_offset_res: upper 4 bits = header length in 32-bit words. */
typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t  data_offset_res;
    uint8_t  flags;
    uint16_t window_size;
    uint16_t checksum;
    uint16_t urgent_ptr;
} __attribute__((packed)) tcp_header_t;

/* UDP header — 8 bytes. */
typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;       /* header + payload */
    uint16_t checksum;
} __attribute__((packed)) udp_header_t;

/* TCP flag bitmasks. */
#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10
#define TCP_URG 0x20
#define TCP_ECE 0x40
#define TCP_CWR 0x80

/* Parsed TCP segment in host byte order. */
typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;

    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t  flags;
    uint16_t window_size;
    uint8_t  ttl;                /* raw TTL from IP header — used for OS fingerprinting */

    const uint8_t *payload;      /* points into the original capture buffer */
    uint16_t       payload_len;
} tcp_segment_t;

/* Parsed UDP datagram in host byte order. */
typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;

    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  ttl;

    const uint8_t *payload;
    uint16_t       payload_len;
} udp_segment_t;

/* Parse a raw Ethernet frame into a tcp_segment_t.
   Returns 0 on success, -1 if the frame is not a valid TCP/IPv4 packet. */
int parser_parse(const uint8_t *frame, size_t len, tcp_segment_t *out);

/* Parse a raw Ethernet frame into a udp_segment_t.
   Returns 0 on success, -1 if the frame is not a valid UDP/IPv4 packet. */
int parser_parse_udp(const uint8_t *frame, size_t len, udp_segment_t *out);

/* Convert a host-order IPv4 address to "a.b.c.d".
   buf must be at least INET_ADDRSTRLEN (16) bytes. */
void parser_ip_to_str(uint32_t ip, char *buf, size_t buf_size);

/* Convert a TCP flags byte to a readable string like "SYN|ACK".
   buf must be at least 32 bytes. */
void parser_flags_to_str(uint8_t flags, char *buf, size_t buf_size);

#endif /* TCPWATCH_PARSER_H */
