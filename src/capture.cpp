#include "capture.hpp"

#include <atomic>
#include <array>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <string>

#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>

#ifdef __linux__
#include <netpacket/packet.h>
#include <net/ethernet.h>
#include <arpa/inet.h>
#else
// Stub definitions so the code at least compiles on non-Linux platforms.
// Actual capture requires AF_PACKET (Linux only).
#include <net/ethernet.h>
#include <arpa/inet.h>
#ifndef ETH_P_ALL
#define ETH_P_ALL 0x0003
#endif
#ifndef AF_PACKET
#define AF_PACKET 17
#endif
struct sockaddr_ll {
    unsigned short sll_family;
    unsigned short sll_protocol;
    int            sll_ifindex;
    unsigned short sll_hatype;
    unsigned char  sll_pkttype;
    unsigned char  sll_halen;
    unsigned char  sll_addr[8];
};
#endif

static constexpr std::size_t CAPTURE_BUF_SIZE = 65536;

CaptureSocket::CaptureSocket(const std::string& interface)
    : iface_(interface)
{
    fd_ = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd_ < 0) {
        throw Error(std::string("socket(): ") + std::strerror(errno)
                    + " — are you running as root / with CAP_NET_RAW?");
    }

    try {
        bind_to_interface();
        set_promiscuous(true);
    } catch (...) {
        close_socket();
        throw;
    }
}

CaptureSocket::~CaptureSocket()
{
    if (fd_ >= 0) {
        set_promiscuous(false);
        close_socket();
    }
}

CaptureSocket::CaptureSocket(CaptureSocket&& other) noexcept
    : fd_(other.fd_), iface_(std::move(other.iface_))
{
    other.fd_ = -1;
}

CaptureSocket& CaptureSocket::operator=(CaptureSocket&& other) noexcept
{
    if (this != &other) {
        close_socket();
        fd_       = other.fd_;
        iface_    = std::move(other.iface_);
        other.fd_ = -1;
    }
    return *this;
}

void CaptureSocket::loop(std::atomic<bool>& running, FrameCallback cb)
{
    std::array<uint8_t, CAPTURE_BUF_SIZE> buf{};

    while (running.load(std::memory_order_relaxed)) {
        const ssize_t n = ::recvfrom(fd_,
                                     buf.data(), buf.size(),
                                     0,
                                     nullptr,
                                     nullptr);

        if (n < 0) {
            if (errno == EINTR) continue;
            throw Error(std::string("recvfrom(): ") + std::strerror(errno));
        }

        if (n == 0) continue;

        cb(buf.data(), static_cast<std::size_t>(n));
    }
}

// Resolves the interface index by name and binds the socket to it.
void CaptureSocket::bind_to_interface()
{
    struct ifreq ifr{};
    std::strncpy(ifr.ifr_name, iface_.c_str(), IFNAMSIZ - 1);

    if (::ioctl(fd_, SIOCGIFINDEX, &ifr) < 0) {
        throw Error(std::string("ioctl(SIOCGIFINDEX) for '") + iface_
                    + "': " + std::strerror(errno));
    }

    struct sockaddr_ll addr{};
    addr.sll_family   = AF_PACKET;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex  = ifr.ifr_ifindex;

    if (::bind(fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        throw Error(std::string("bind() to '") + iface_
                    + "': " + std::strerror(errno));
    }
}

// Reads current interface flags, flips IFF_PROMISC, and writes them back.
void CaptureSocket::set_promiscuous(bool enable)
{
    struct ifreq ifr{};
    std::strncpy(ifr.ifr_name, iface_.c_str(), IFNAMSIZ - 1);

    if (::ioctl(fd_, SIOCGIFFLAGS, &ifr) < 0) {
        throw Error(std::string("ioctl(SIOCGIFFLAGS): ") + std::strerror(errno));
    }

    if (enable)
        ifr.ifr_flags |=  IFF_PROMISC;
    else
        ifr.ifr_flags &= ~IFF_PROMISC;

    if (::ioctl(fd_, SIOCSIFFLAGS, &ifr) < 0) {
        throw Error(std::string("ioctl(SIOCSIFFLAGS): ") + std::strerror(errno));
    }
}

void CaptureSocket::close_socket() noexcept
{
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}
