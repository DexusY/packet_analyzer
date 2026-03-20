// capture.cpp - raw socket capture layer, this is where we actually talk to the kernel
// opens AF_PACKET socket, binds to interface, sets promisc mode so we see ALL traffic
// linux only rn - uses AF_PACKET which is a linux thing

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
// macOS/BSD dont have AF_PACKET so we define what we need to at least compile
// actual packet capture on mac would need BPF or libpcap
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

// max ethernet frame size we'll handle (no jumbo frames sorry)
static constexpr std::size_t CAPTURE_BUF_SIZE = 65536;

// constructor - opens raw socket n puts NIC in promisc mode
// promisc = we see everyones packets not just ours, thats the whole point
CaptureSocket::CaptureSocket(const std::string& interface)
    : iface_(interface)
{
    // AF_PACKET + SOCK_RAW = gimme full ethernet frames with headers
    // ETH_P_ALL = capture every ethertype not just ip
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

// destructor - turns off promisc mode n closes the socket
CaptureSocket::~CaptureSocket()
{
    if (fd_ >= 0) {
        set_promiscuous(false);
        close_socket();
    }
}

// move constructor - just yoink the fd from the other object
CaptureSocket::CaptureSocket(CaptureSocket&& other) noexcept
    : fd_(other.fd_), iface_(std::move(other.iface_))
{
    other.fd_ = -1;
}

// move assignment - same idea, swap ownership of the fd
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

// the main loop - sits here reading frames til g_running goes false
// buffer lives on the stack so no heap allocs in the hot path
void CaptureSocket::loop(std::atomic<bool>& running, FrameCallback cb)
{
    std::array<uint8_t, CAPTURE_BUF_SIZE> buf{};

    while (running.load(std::memory_order_relaxed)) {
        // recvfrom blocks til a frame shows up
        const ssize_t n = ::recvfrom(fd_,
                                     buf.data(), buf.size(),
                                     0,
                                     nullptr,
                                     nullptr);

        if (n < 0) {
            if (errno == EINTR) continue;   // signal interrupted us, just retry
            throw Error(std::string("recvfrom(): ") + std::strerror(errno));
        }

        if (n == 0) continue;

        cb(buf.data(), static_cast<std::size_t>(n));
    }
}

// binds socket to a specific interface so we only get frames from that NIC
// looks up interface index by name (like "eth0" -> 2) then binds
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

// toggles promiscuous mode on the interface
// reads current flags with SIOCGIFFLAGS, flips IFF_PROMISC bit, writes back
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

// closes the fd if its open, noexcept so destructor is safe
void CaptureSocket::close_socket() noexcept
{
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}
