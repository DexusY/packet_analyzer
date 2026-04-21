#include "capture_pcap.h"
#include <stdio.h>
#include <string.h>

#ifdef HAVE_PCAP

int capture_pcap_init(capture_pcap_t *cap, const char *filepath)
{
    if (!cap || !filepath) return -1;

    char errbuf[PCAP_ERRBUF_SIZE];
    cap->handle = pcap_open_offline(filepath, errbuf);
    if (!cap->handle) {
        fprintf(stderr, "[capture_pcap] cannot open '%s': %s\n",
                filepath, errbuf);
        return -1;
    }

    if (pcap_datalink(cap->handle) != DLT_EN10MB) {
        fprintf(stderr, "[capture_pcap] '%s': unsupported link type %d "
                "(only Ethernet / DLT_EN10MB supported)\n",
                filepath, pcap_datalink(cap->handle));
        pcap_close(cap->handle);
        cap->handle = NULL;
        return -1;
    }

    return 0;
}

void capture_pcap_loop(capture_pcap_t *cap, volatile sig_atomic_t *running,
                       capture_frame_cb cb, void *user)
{
    struct pcap_pkthdr *header;
    const uint8_t      *data;

    while (*running) {
        int rc = pcap_next_ex(cap->handle, &header, (const u_char **)&data);
        if (rc == 0)  continue;                    /* timeout, keep polling */
        if (rc < 0)   break;                       /* EOF or read error    */
        if (header->caplen > 0)
            cb(data, (size_t)header->caplen, user);
    }
}

void capture_pcap_destroy(capture_pcap_t *cap)
{
    if (cap && cap->handle) {
        pcap_close(cap->handle);
        cap->handle = NULL;
    }
}

#else /* !HAVE_PCAP — stub so the binary links without libpcap */

int capture_pcap_init(capture_pcap_t *cap, const char *filepath)
{
    (void)cap; (void)filepath;
    fprintf(stderr, "[capture_pcap] replay mode requires libpcap — "
            "rebuild with: make PCAP=1\n");
    return -1;
}

void capture_pcap_loop(capture_pcap_t *cap, volatile sig_atomic_t *running,
                       capture_frame_cb cb, void *user)
{
    (void)cap; (void)running; (void)cb; (void)user;
}

void capture_pcap_destroy(capture_pcap_t *cap) { (void)cap; }

#endif /* HAVE_PCAP */
