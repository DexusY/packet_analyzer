// parser.hpp - this parses raw bytes from the wire into actual usable structs
// goes ethernet -> ipv4 -> tcp, all hand-written no libraries
// the whole point of this project is to learn how this stuff works under the hood

#pragma once

#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <arpa/inet.h>
#include <netinet/in.h>

// ethernet II header - 14 bytes, the first thing in every frame
// ether_type tells us whats inside (0x0800 = ipv4, 0x86DD = ipv6)
struct EtherHeader {
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t ether_type;
} __attribute__((packed));

constexpr uint16_t ETHERTYPE_IPV4 = 0x0800;

// ipv4 header - minimum 20 bytes, can be longer if theres options
// version_ihl is two fields crammed into one byte cuz networking loves that
// upper nibble = version (always 4), lower nibble = header length in 32-bit words
struct IPv4Header {
    uint8_t  version_ihl;
    uint8_t  dscp_ecn;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_frag;
    uint8_t  ttl;
    uint8_t  protocol;      // 6 = TCP, 17 = UDP, 1 = ICMP
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
} __attribute__((packed));

// tcp header - also minimum 20 bytes
// data_offset_res is another "two fields in one byte" situation
// upper 4 bits = data offset (header len in 32-bit words), lower 4 = reserved
struct TCPHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t  data_offset_res;
    uint8_t  flags;
    uint16_t window_size;
    uint16_t checksum;
    uint16_t urgent_ptr;
} __attribute__((packed));

// tcp flag bitmasks - u AND these with the flags byte to check whats set
namespace TCPFlags {
    constexpr uint8_t FIN = 0x01;
    constexpr uint8_t SYN = 0x02;
    constexpr uint8_t RST = 0x04;
    constexpr uint8_t PSH = 0x08;
    constexpr uint8_t ACK = 0x10;
    constexpr uint8_t URG = 0x20;
    constexpr uint8_t ECE = 0x40;
    constexpr uint8_t CWR = 0x80;
}

// this is the clean parsed version of a tcp segment in host byte order
// the rest of the program works with this, never with raw headers directly
struct TCPSegment {
    uint32_t src_ip;
    uint32_t dst_ip;

    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t  flags;
    uint16_t window_size;

    // points into the original capture buffer, dont free this
    const uint8_t* payload;
    uint16_t       payload_len;

    // lil helpers to check flags without doing bitwise stuff everywhere
    bool has(uint8_t flag)  const { return (flags & flag) != 0; }
    bool is_syn()           const { return has(TCPFlags::SYN) && !has(TCPFlags::ACK); }
    bool is_syn_ack()       const { return has(TCPFlags::SYN) &&  has(TCPFlags::ACK); }
    bool is_rst()           const { return has(TCPFlags::RST); }
    bool is_fin()           const { return has(TCPFlags::FIN); }
    bool is_ack()           const { return has(TCPFlags::ACK); }
};

// parser namespace - all stateless free functions
// returns nullopt on anything malformed so callers just check with if(!result)
namespace Parser {

// checks if the frame starts with a valid ethernet header and its ipv4
// returns where the ip header starts (byte 14) or nullopt if nah
inline std::optional<std::size_t> ethernet_offset(const uint8_t* frame, std::size_t len)
{
    constexpr std::size_t ETH_HDR_LEN = 14;
    if (len < ETH_HDR_LEN) return std::nullopt;

    const auto* eth = reinterpret_cast<const EtherHeader*>(frame);
    if (ntohs(eth->ether_type) != ETHERTYPE_IPV4) return std::nullopt;

    return ETH_HDR_LEN;
}

// finds where tcp header starts by reading the ipv4 header
// checks protocol field to make sure its actually tcp (protocol 6)
// IHL field gives us header length cuz ip headers can have variable size options
inline std::optional<std::size_t> ipv4_offset(const uint8_t* frame, std::size_t len,
                                                std::size_t ip_start)
{
    constexpr std::size_t IP_MIN_LEN = 20;
    if (len < ip_start + IP_MIN_LEN) return std::nullopt;

    const auto* ip = reinterpret_cast<const IPv4Header*>(frame + ip_start);
    if (ip->protocol != IPPROTO_TCP) return std::nullopt;

    const std::size_t ip_hdr_len = static_cast<std::size_t>(ip->version_ihl & 0x0F) * 4;
    if (ip_hdr_len < IP_MIN_LEN) return std::nullopt;

    return ip_start + ip_hdr_len;
}

// the big one - parses a full raw frame: ethernet -> ipv4 -> tcp -> payload
// converts everything from network byte order to host byte order
// returns a nice clean TCPSegment or nullopt if the frame aint tcp/ipv4
inline std::optional<TCPSegment> parse(const uint8_t* frame, std::size_t len)
{
    auto ip_start = ethernet_offset(frame, len);
    if (!ip_start) return std::nullopt;

    auto tcp_start = ipv4_offset(frame, len, *ip_start);
    if (!tcp_start) return std::nullopt;

    constexpr std::size_t TCP_MIN_LEN = 20;
    if (len < *tcp_start + TCP_MIN_LEN) return std::nullopt;

    const auto* ip  = reinterpret_cast<const IPv4Header*>(frame + *ip_start);
    const auto* tcp = reinterpret_cast<const TCPHeader*>(frame + *tcp_start);

    // data_offset upper nibble tells us tcp header size in 32-bit words
    const std::size_t tcp_hdr_len = static_cast<std::size_t>(tcp->data_offset_res >> 4) * 4;
    if (tcp_hdr_len < TCP_MIN_LEN) return std::nullopt;

    const std::size_t payload_start = *tcp_start + tcp_hdr_len;
    const std::size_t payload_len   = (len > payload_start) ? (len - payload_start) : 0;

    // ntohl/ntohs convert from network byte order (big endian) to whatever the host uses
    TCPSegment seg{};
    seg.src_ip      = ntohl(ip->src_ip);
    seg.dst_ip      = ntohl(ip->dst_ip);
    seg.src_port    = ntohs(tcp->src_port);
    seg.dst_port    = ntohs(tcp->dst_port);
    seg.seq_num     = ntohl(tcp->seq_num);
    seg.ack_num     = ntohl(tcp->ack_num);
    seg.flags       = tcp->flags;
    seg.window_size = ntohs(tcp->window_size);
    seg.payload     = (payload_len > 0) ? (frame + payload_start) : nullptr;
    seg.payload_len = static_cast<uint16_t>(payload_len);

    return seg;
}

// turns a uint32 ip into "a.b.c.d" string
// gotta convert back to network order cuz inet_ntop expects that lol
inline std::string ip_to_str(uint32_t ip)
{
    char buf[INET_ADDRSTRLEN];
    uint32_t net = htonl(ip);
    ::inet_ntop(AF_INET, &net, buf, sizeof(buf));
    return {buf};
}

// turns flags byte into readable string like "SYN|ACK" or "RST"
inline std::string flags_to_str(uint8_t flags)
{
    std::string out;
    auto add = [&](const char* name) {
        if (!out.empty()) out += '|';
        out += name;
    };
    if (flags & TCPFlags::SYN) add("SYN");
    if (flags & TCPFlags::ACK) add("ACK");
    if (flags & TCPFlags::RST) add("RST");
    if (flags & TCPFlags::FIN) add("FIN");
    if (flags & TCPFlags::PSH) add("PSH");
    if (flags & TCPFlags::URG) add("URG");
    if (out.empty()) out = "NONE";
    return out;
}

} // namespace Parser
