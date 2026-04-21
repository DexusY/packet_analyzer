#include "capture.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>

#ifdef __linux__
#include <netpacket/packet.h>
#include <net/ethernet.h>
#include <arpa/inet.h>
#else
/* Stub definitions so the code compiles on non-Linux (capture won't work). */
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

#define CAPTURE_BUF_SIZE 65536

static int bind_to_interface(capture_t *cap)
{
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", cap->iface);

    if (ioctl(cap->fd, SIOCGIFINDEX, &ifr) < 0) {
        fprintf(stderr, "[error] ioctl(SIOCGIFINDEX) for '%s': %s\n",
                cap->iface, strerror(errno));
        return -1;
    }

    struct sockaddr_ll addr;
    memset(&addr, 0, sizeof(addr));
    addr.sll_family   = AF_PACKET;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex  = ifr.ifr_ifindex;

    if (bind(cap->fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "[error] bind() to '%s': %s\n",
                cap->iface, strerror(errno));
        return -1;
    }

    return 0;
}

static int set_promiscuous(capture_t *cap, int enable)
{
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", cap->iface);

    if (ioctl(cap->fd, SIOCGIFFLAGS, &ifr) < 0) {
        fprintf(stderr, "[error] ioctl(SIOCGIFFLAGS): %s\n", strerror(errno));
        return -1;
    }

    if (enable)
        ifr.ifr_flags |=  IFF_PROMISC;
    else
        ifr.ifr_flags &= ~IFF_PROMISC;

    if (ioctl(cap->fd, SIOCSIFFLAGS, &ifr) < 0) {
        fprintf(stderr, "[error] ioctl(SIOCSIFFLAGS): %s\n", strerror(errno));
        return -1;
    }

    return 0;
}

int capture_init(capture_t *cap, const char *interface)
{
    if (!cap || !interface) return -1;

    memset(cap, 0, sizeof(*cap));
    cap->fd = -1;
    strncpy(cap->iface, interface, sizeof(cap->iface) - 1);

    cap->fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (cap->fd < 0) {
        fprintf(stderr, "[error] socket(): %s — are you running as root / with CAP_NET_RAW?\n",
                strerror(errno));
        return -1;
    }

    if (bind_to_interface(cap) < 0 || set_promiscuous(cap, 1) < 0) {
        capture_destroy(cap);
        return -1;
    }

    return 0;
}

void capture_loop(capture_t *cap, volatile sig_atomic_t *running,
                  volatile sig_atomic_t *reload,
                  capture_frame_cb cb, void *user)
{
    uint8_t buf[CAPTURE_BUF_SIZE];

    while (*running) {
        ssize_t n = recvfrom(cap->fd, buf, sizeof(buf), 0, NULL, NULL);

        if (n < 0) {
            if (errno == EINTR) {
                if (reload && *reload) return;  /* SIGHUP — let caller reload */
                continue;
            }
            fprintf(stderr, "[error] recvfrom(): %s\n", strerror(errno));
            break;
        }

        if (n == 0) continue;

        cb(buf, (size_t)n, user);
    }
}

void capture_destroy(capture_t *cap)
{
    if (!cap) return;
    if (cap->fd >= 0) {
        set_promiscuous(cap, 0);
        close(cap->fd);
        cap->fd = -1;
    }
}
