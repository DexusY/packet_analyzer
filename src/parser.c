#include "parser.h"

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#define ETH_HDR_LEN  14
#define IP_MIN_LEN   20
#define TCP_MIN_LEN  20

int parser_parse(const uint8_t *frame, size_t len, tcp_segment_t *out)
{
    if (!frame || !out) return -1;

    /* Ethernet */
    if (len < ETH_HDR_LEN) return -1;
    const ether_header_t *eth = (const ether_header_t *)frame;
    if (ntohs(eth->ether_type) != ETHERTYPE_IPV4) return -1;

    /* IPv4 */
    size_t ip_start = ETH_HDR_LEN;
    if (len < ip_start + IP_MIN_LEN) return -1;

    const ipv4_header_t *ip = (const ipv4_header_t *)(frame + ip_start);
    if (ip->protocol != IPPROTO_TCP) return -1;

    size_t ip_hdr_len = (size_t)(ip->version_ihl & 0x0F) * 4;
    if (ip_hdr_len < IP_MIN_LEN) return -1;

    /* TCP */
    size_t tcp_start = ip_start + ip_hdr_len;
    if (len < tcp_start + TCP_MIN_LEN) return -1;

    const tcp_header_t *tcp = (const tcp_header_t *)(frame + tcp_start);

    size_t tcp_hdr_len = (size_t)(tcp->data_offset_res >> 4) * 4;
    if (tcp_hdr_len < TCP_MIN_LEN) return -1;

    size_t payload_start = tcp_start + tcp_hdr_len;
    size_t payload_len   = (len > payload_start) ? (len - payload_start) : 0;

    memset(out, 0, sizeof(*out));
    out->src_ip      = ntohl(ip->src_ip);
    out->dst_ip      = ntohl(ip->dst_ip);
    out->ttl         = ip->ttl;
    out->src_port    = ntohs(tcp->src_port);
    out->dst_port    = ntohs(tcp->dst_port);
    out->seq_num     = ntohl(tcp->seq_num);
    out->ack_num     = ntohl(tcp->ack_num);
    out->flags       = tcp->flags;
    out->window_size = ntohs(tcp->window_size);
    out->payload     = (payload_len > 0) ? (frame + payload_start) : NULL;
    out->payload_len = (uint16_t)payload_len;

    return 0;
}

void parser_ip_to_str(uint32_t ip, char *buf, size_t buf_size)
{
    uint32_t net = htonl(ip);
    inet_ntop(AF_INET, &net, buf, (socklen_t)buf_size);
}

void parser_flags_to_str(uint8_t flags, char *buf, size_t buf_size)
{
    buf[0] = '\0';
    size_t pos = 0;

    const struct { uint8_t mask; const char *name; } table[] = {
        { TCP_SYN, "SYN" }, { TCP_ACK, "ACK" }, { TCP_RST, "RST" },
        { TCP_FIN, "FIN" }, { TCP_PSH, "PSH" }, { TCP_URG, "URG" },
    };

    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if (!(flags & table[i].mask)) continue;
        if (pos > 0 && pos < buf_size - 1) buf[pos++] = '|';
        size_t nlen = strlen(table[i].name);
        if (pos + nlen >= buf_size) break;
        memcpy(buf + pos, table[i].name, nlen);
        pos += nlen;
    }

    if (pos == 0 && buf_size > 4) {
        memcpy(buf, "NONE", 4);
        pos = 4;
    }
    if (pos < buf_size) buf[pos] = '\0';
}
