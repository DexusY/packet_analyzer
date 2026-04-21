#include "attacker_profile.h"
#include "db_logger.h"
#include "parser.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <arpa/inet.h>

/* ------------------------------------------------------------------ */
/*  Well-known port → service name mapping                            */
/* ------------------------------------------------------------------ */

typedef struct { uint16_t port; const char *name; } port_name_t;

static const port_name_t known_ports[] = {
    {   20, "FTP-data"    }, {   21, "FTP"         }, {   22, "SSH"         },
    {   23, "Telnet"      }, {   25, "SMTP"        }, {   53, "DNS"         },
    {   80, "HTTP"        }, {  110, "POP3"        }, {  111, "RPC"         },
    {  135, "MS-RPC"      }, {  139, "NetBIOS"     }, {  143, "IMAP"        },
    {  443, "HTTPS"       }, {  445, "SMB"         }, {  465, "SMTPS"       },
    {  587, "SMTP-submit" }, {  993, "IMAPS"       }, {  995, "POP3S"       },
    { 1433, "MSSQL"       }, { 1521, "Oracle-DB"   }, { 2049, "NFS"         },
    { 3306, "MySQL"       }, { 3389, "RDP"         }, { 5432, "PostgreSQL"  },
    { 5900, "VNC"         }, { 6379, "Redis"       }, { 8080, "HTTP-proxy"  },
    { 8443, "HTTPS-alt"   }, { 9200, "Elasticsearch"}, { 9300, "ES-cluster" },
    {11211, "Memcached"   }, {27017, "MongoDB"     },
};

#define KNOWN_PORTS_COUNT (sizeof(known_ports) / sizeof(known_ports[0]))

static const char *port_to_service(uint16_t port)
{
    for (size_t i = 0; i < KNOWN_PORTS_COUNT; i++) {
        if (known_ports[i].port == port) return known_ports[i].name;
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/*  Service category from port ranges                                 */
/* ------------------------------------------------------------------ */

static const char *port_to_category(uint16_t port)
{
    /* Databases */
    if (port == 3306 || port == 5432 || port == 1433 ||
        port == 1521 || port == 27017 || port == 6379 ||
        port == 9200 || port == 9300 || port == 11211)
        return "Database";

    /* Web */
    if (port == 80 || port == 443 || port == 8080 || port == 8443)
        return "Web";

    /* Mail */
    if (port == 25 || port == 465 || port == 587 ||
        port == 110 || port == 143 || port == 993 || port == 995)
        return "Mail";

    /* Remote access */
    if (port == 22 || port == 23 || port == 3389 || port == 5900)
        return "Remote-access";

    /* File sharing */
    if (port == 20 || port == 21 || port == 139 || port == 445 || port == 2049)
        return "File-sharing";

    /* DNS */
    if (port == 53) return "DNS";

    /* System services */
    if (port == 111 || port == 135) return "System-RPC";

    if (port < 1024) return "System-service";

    return "Application";
}

/* ------------------------------------------------------------------ */
/*  OS fingerprinting from TTL + window size                          */
/* ------------------------------------------------------------------ */

static uint8_t guess_initial_ttl(uint8_t observed)
{
    if (observed <= 64)  return 64;   /* Linux, macOS, iOS, Android */
    if (observed <= 128) return 128;  /* Windows */
    return 255;                       /* Solaris, Cisco IOS, FreeBSD */
}

static void fingerprint_os(attacker_profile_t *p)
{
    uint8_t  ttl = p->ttl_initial;
    uint16_t win = p->window_size;

    if (ttl == 64) {
        if (win == 5840 || win == 14600 || win == 29200 || win == 65535)
            snprintf(p->os_guess, sizeof(p->os_guess), "Linux");
        else if (win == 65535 || win == 32768)
            snprintf(p->os_guess, sizeof(p->os_guess), "macOS/BSD");
        else
            snprintf(p->os_guess, sizeof(p->os_guess), "Linux/Unix (TTL=64)");
    } else if (ttl == 128) {
        if (win == 8192 || win == 65535 || win == 64240)
            snprintf(p->os_guess, sizeof(p->os_guess), "Windows");
        else
            snprintf(p->os_guess, sizeof(p->os_guess), "Windows (TTL=128)");
    } else if (ttl == 255) {
        snprintf(p->os_guess, sizeof(p->os_guess), "Solaris/Cisco (TTL=255)");
    } else {
        snprintf(p->os_guess, sizeof(p->os_guess), "Unknown (TTL=%u)", ttl);
    }
}

/* ------------------------------------------------------------------ */
/*  IP classification                                                 */
/* ------------------------------------------------------------------ */

static void classify_ip(attacker_profile_t *p)
{
    uint32_t ip = p->src_ip;
    uint8_t a = (ip >> 24) & 0xFF;
    uint8_t b = (ip >> 16) & 0xFF;

    if (ip == 0) {
        snprintf(p->ip_class, sizeof(p->ip_class), "Unspecified (0.0.0.0)");
    } else if (a == 0) {
        snprintf(p->ip_class, sizeof(p->ip_class), "Reserved (0.0.0.0/8)");
    } else if (a == 127) {
        snprintf(p->ip_class, sizeof(p->ip_class), "Loopback");
    } else if (a == 10) {
        snprintf(p->ip_class, sizeof(p->ip_class), "Private (10.0.0.0/8)");
    } else if (a == 172 && b >= 16 && b <= 31) {
        snprintf(p->ip_class, sizeof(p->ip_class), "Private (172.16.0.0/12)");
    } else if (a == 192 && b == 168) {
        snprintf(p->ip_class, sizeof(p->ip_class), "Private (192.168.0.0/16)");
    } else if (a == 169 && b == 254) {
        snprintf(p->ip_class, sizeof(p->ip_class), "Link-local");
    } else if (a >= 224 && a <= 239) {
        snprintf(p->ip_class, sizeof(p->ip_class), "Multicast");
    } else if (a >= 240) {
        snprintf(p->ip_class, sizeof(p->ip_class), "Reserved");
    } else {
        snprintf(p->ip_class, sizeof(p->ip_class), "Public");
    }
}

/* ------------------------------------------------------------------ */
/*  Profile table                                                     */
/* ------------------------------------------------------------------ */

static attacker_profile_t profiles[AP_MAX_PROFILES];
static pthread_mutex_t    ap_lock;

static uint32_t ip_hash(uint32_t ip)
{
    ip = ((ip >> 16) ^ ip) * 0x45d9f3b;
    ip = ((ip >> 16) ^ ip) * 0x45d9f3b;
    ip =  (ip >> 16) ^ ip;
    return ip;
}

static attacker_profile_t *profile_find_or_create(uint32_t src_ip)
{
    uint32_t idx = ip_hash(src_ip) % AP_MAX_PROFILES;

    for (uint32_t i = 0; i < AP_MAX_PROFILES; i++) {
        uint32_t slot = (idx + i) % AP_MAX_PROFILES;
        attacker_profile_t *p = &profiles[slot];

        if (!p->occupied) {
            memset(p, 0, sizeof(*p));
            p->src_ip   = src_ip;
            p->occupied = 1;
            classify_ip(p);
            return p;
        }
        if (p->src_ip == src_ip) return p;
    }
    static int warned;
    if (!warned) { fprintf(stderr, "[attacker_profile] profile table full, dropping entries\n"); warned = 1; }
    return NULL;
}

/* ------------------------------------------------------------------ */
/*  Target tracking                                                   */
/* ------------------------------------------------------------------ */

static void record_target(attacker_profile_t *p, uint16_t port)
{
    if (port == 0) return;

    for (int i = 0; i < p->target_count; i++) {
        if (p->targets[i].port == port) {
            p->targets[i].hit_count++;
            return;
        }
    }

    if (p->target_count < AP_MAX_TARGETS) {
        target_entry_t *t = &p->targets[p->target_count];
        t->port      = port;
        t->service   = port_to_service(port);
        t->hit_count = 1;
        p->target_count++;
    }
}

/* ------------------------------------------------------------------ */
/*  Attack type tracking                                              */
/* ------------------------------------------------------------------ */

static void record_attack_type(attacker_profile_t *p, const char *module, time_t now)
{
    for (int i = 0; i < p->attack_type_count; i++) {
        if (strcmp(p->attack_types[i].name, module) == 0) {
            p->attack_types[i].count++;
            p->attack_types[i].last_seen = now;
            return;
        }
    }

    if (p->attack_type_count < AP_MAX_ATTACK_TYPES) {
        attack_type_entry_t *a = &p->attack_types[p->attack_type_count];
        a->name       = module;
        a->count      = 1;
        a->first_seen = now;
        a->last_seen  = now;
        p->attack_type_count++;
    }
}

/* ------------------------------------------------------------------ */
/*  Public API                                                        */
/* ------------------------------------------------------------------ */

void ap_init(void)
{
    memset(profiles, 0, sizeof(profiles));
    pthread_mutex_init(&ap_lock, NULL);
}

void ap_feed_packet(const tcp_segment_t *seg)
{
    time_t now = time(NULL);

    pthread_mutex_lock(&ap_lock);

    attacker_profile_t *p = profile_find_or_create(seg->src_ip);
    if (!p) { pthread_mutex_unlock(&ap_lock); return; }

    p->total_packets++;
    if (p->first_seen == 0) p->first_seen = now;
    p->last_seen = now;

    /* Capture fingerprint data from the first packet we see. */
    if (p->ttl_observed == 0) {
        p->ttl_observed = seg->ttl;
        p->ttl_initial  = guess_initial_ttl(seg->ttl);
        p->window_size  = seg->window_size;
        fingerprint_os(p);
    }

    pthread_mutex_unlock(&ap_lock);
}

void ap_record_alert(const alert_t *alert, const tcp_segment_t *seg)
{
    uint32_t ip = alert->src_ip;
    if (ip == 0) ip = seg->src_ip;

    time_t now = time(NULL);

    pthread_mutex_lock(&ap_lock);

    attacker_profile_t *p = profile_find_or_create(ip);
    if (!p) { pthread_mutex_unlock(&ap_lock); return; }

    p->total_alerts++;
    if (p->first_seen == 0) p->first_seen = now;
    p->last_seen = now;

    if (p->ttl_observed == 0) {
        p->ttl_observed = seg->ttl;
        p->ttl_initial  = guess_initial_ttl(seg->ttl);
        p->window_size  = seg->window_size;
        fingerprint_os(p);
    }

    if ((int)alert->level >= 0 && (int)alert->level <= 4)
        p->severity_counts[alert->level]++;

    record_attack_type(p, alert->module, now);
    record_target(p, alert->dst_port);

    pthread_mutex_unlock(&ap_lock);
}

/* ------------------------------------------------------------------ */
/*  Reverse DNS lookup (called at dump time, not on the capture path) */
/* ------------------------------------------------------------------ */

static void resolve_rdns(attacker_profile_t *p)
{
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(p->src_ip);

    char host[sizeof(p->rdns)];
    int rc = getnameinfo((struct sockaddr *)&sa, sizeof(sa),
                         host, sizeof(host), NULL, 0, NI_NAMEREQD);
    if (rc == 0) {
        snprintf(p->rdns, sizeof(p->rdns), "%s", host);
    } else {
        snprintf(p->rdns, sizeof(p->rdns), "N/A");
    }
}

/* ------------------------------------------------------------------ */
/*  Dump profiles to disk                                             */
/* ------------------------------------------------------------------ */

static void fmt_time(time_t t, char *buf, size_t sz)
{
    if (t == 0) { snprintf(buf, sz, "N/A"); return; }
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(buf, sz, "%Y-%m-%d %H:%M:%S", &tm);
}

static void dump_one(const attacker_profile_t *p)
{
    char ip_str[16];
    parser_ip_to_str(p->src_ip, ip_str, sizeof(ip_str));

    /* Build filename: logs/ip/<ip>.profile */
    char path[128];
    snprintf(path, sizeof(path), "logs/ip/%s.profile", ip_str);

    FILE *f = fopen(path, "w");
    if (!f) {
        fprintf(stderr, "ap: cannot write %s: %s\n", path, strerror(errno));
        return;
    }

    char first_str[32], last_str[32];
    fmt_time(p->first_seen, first_str, sizeof(first_str));
    fmt_time(p->last_seen,  last_str,  sizeof(last_str));

    double duration = (p->last_seen > p->first_seen)
                    ? difftime(p->last_seen, p->first_seen) : 0;
    double alert_freq = (duration > 0)
                      ? (double)p->total_alerts / duration : (double)p->total_alerts;

    uint8_t hops = (p->ttl_initial > p->ttl_observed)
                 ? (uint8_t)(p->ttl_initial - p->ttl_observed) : 0;

    fprintf(f, "======================================================\n");
    fprintf(f, "  ATTACKER PROFILE: %s\n", ip_str);
    fprintf(f, "======================================================\n\n");

    fprintf(f, "[IP Information]\n");
    fprintf(f, "  Address        : %s\n", ip_str);
    fprintf(f, "  Reverse DNS    : %s\n", p->rdns);
    fprintf(f, "  Classification : %s\n", p->ip_class);
    fprintf(f, "\n");

    fprintf(f, "[OS Fingerprint]\n");
    fprintf(f, "  TTL observed   : %u\n", p->ttl_observed);
    fprintf(f, "  TTL initial    : %u (estimated)\n", p->ttl_initial);
    fprintf(f, "  Hops estimated : %u\n", hops);
    fprintf(f, "  Window size    : %u\n", p->window_size);
    fprintf(f, "  OS guess       : %s\n", p->os_guess);
    fprintf(f, "\n");

    fprintf(f, "[Timeline]\n");
    fprintf(f, "  First seen     : %s\n", first_str);
    fprintf(f, "  Last seen      : %s\n", last_str);
    fprintf(f, "  Duration       : %.0f seconds\n", duration);
    fprintf(f, "  Total packets  : %u\n", p->total_packets);
    fprintf(f, "  Total alerts   : %u\n", p->total_alerts);
    fprintf(f, "  Alert frequency: %.2f alerts/sec\n", alert_freq);
    fprintf(f, "\n");

    fprintf(f, "[Severity Distribution]\n");
    fprintf(f, "  INFO           : %u\n", p->severity_counts[ALERT_INFO]);
    fprintf(f, "  LOW            : %u\n", p->severity_counts[ALERT_LOW]);
    fprintf(f, "  MEDIUM         : %u\n", p->severity_counts[ALERT_MEDIUM]);
    fprintf(f, "  HIGH           : %u\n", p->severity_counts[ALERT_HIGH]);
    fprintf(f, "  CRITICAL       : %u\n", p->severity_counts[ALERT_CRITICAL]);
    fprintf(f, "\n");

    if (p->attack_type_count > 0) {
        fprintf(f, "[Attack Types]\n");
        for (int i = 0; i < p->attack_type_count; i++) {
            const attack_type_entry_t *a = &p->attack_types[i];
            char a_first[32], a_last[32];
            fmt_time(a->first_seen, a_first, sizeof(a_first));
            fmt_time(a->last_seen,  a_last,  sizeof(a_last));
            fprintf(f, "  %-16s : %u alerts  (first: %s  last: %s)\n",
                    a->name, a->count, a_first, a_last);
        }
        fprintf(f, "\n");
    }

    if (p->target_count > 0) {
        fprintf(f, "[Targeted Services]\n");
        for (int i = 0; i < p->target_count; i++) {
            const target_entry_t *t = &p->targets[i];
            const char *svc  = t->service ? t->service : "unknown";
            const char *cat  = port_to_category(t->port);
            fprintf(f, "  port %-5u  %-16s  [%s]  hits: %u\n",
                    t->port, svc, cat, t->hit_count);
        }
        fprintf(f, "\n");

        /* Summarise likely attack goal from most-hit category */
        const char *top_cat = NULL;
        uint32_t    top_hits = 0;
        for (int i = 0; i < p->target_count; i++) {
            if (p->targets[i].hit_count > top_hits) {
                top_hits = p->targets[i].hit_count;
                top_cat  = port_to_category(p->targets[i].port);
            }
        }
        if (top_cat) {
            static const struct { const char *cat; const char *desc; } assessments[] = {
                { "Web",           "targeting web servers (HTTP/HTTPS)"    },
                { "Database",      "targeting database services"           },
                { "Remote-access", "targeting remote access (SSH/RDP/VNC)" },
                { "Mail",          "targeting mail infrastructure"         },
                { "DNS",           "targeting DNS infrastructure"          },
                { "File-sharing",  "targeting file sharing services"       },
            };

            fprintf(f, "[Likely Attack Goal]\n");
            fprintf(f, "  Primary target category: %s\n", top_cat);

            const char *desc = NULL;
            for (size_t i = 0; i < sizeof(assessments) / sizeof(assessments[0]); i++) {
                if (strcmp(top_cat, assessments[i].cat) == 0) {
                    desc = assessments[i].desc;
                    break;
                }
            }
            if (desc)
                fprintf(f, "  Assessment: %s\n", desc);
            else
                fprintf(f, "  Assessment: targeting %s services\n", top_cat);
            fprintf(f, "\n");
        }
    }

    /* Attack pattern analysis */
    fprintf(f, "[Attack Pattern Analysis]\n");
    if (p->attack_type_count == 1 && p->target_count <= 2) {
        fprintf(f, "  Pattern: Focused attack — single method, narrow target\n");
    } else if (p->attack_type_count == 1 && p->target_count > 2) {
        fprintf(f, "  Pattern: Wide scan — single method, many targets\n");
    } else if (p->attack_type_count > 1 && p->target_count <= 2) {
        fprintf(f, "  Pattern: Multi-vector — multiple methods, narrow target\n");
    } else if (p->attack_type_count > 1) {
        fprintf(f, "  Pattern: Full reconnaissance — multiple methods and targets\n");
    }

    if (duration > 0 && alert_freq > 100.0)
        fprintf(f, "  Intensity: Very high (>100 alerts/sec) — likely automated tool\n");
    else if (duration > 0 && alert_freq > 10.0)
        fprintf(f, "  Intensity: High (>10 alerts/sec) — likely scripted attack\n");
    else if (duration > 0 && alert_freq > 1.0)
        fprintf(f, "  Intensity: Moderate — possible manual or slow scan\n");
    else
        fprintf(f, "  Intensity: Low — brief or single-burst event\n");

    fprintf(f, "\n======================================================\n");

    fclose(f);
}

void ap_dump_all(void)
{
    /* Ensure logs/ip/ directory exists. */
    mkdir("logs", 0755);
    mkdir("logs/ip", 0755);

    /* Take a snapshot of every profile that has alerts so we can release
       the lock before doing the blocking DNS lookups and file writes. */
    static attacker_profile_t snapshot[AP_MAX_PROFILES];
    int snap_count = 0;

    pthread_mutex_lock(&ap_lock);
    for (uint32_t i = 0; i < AP_MAX_PROFILES; i++) {
        if (!profiles[i].occupied)      continue;
        if (profiles[i].total_alerts == 0) continue;
        snapshot[snap_count++] = profiles[i];
    }
    pthread_mutex_unlock(&ap_lock);

    for (int i = 0; i < snap_count; i++) {
        resolve_rdns(&snapshot[i]);
        dump_one(&snapshot[i]);

        char ip_str[16];
        parser_ip_to_str(snapshot[i].src_ip, ip_str, sizeof(ip_str));
        db_flush_profile_meta(ip_str, snapshot[i].rdns,
                              (uint64_t)snapshot[i].total_packets);
    }

    if (snap_count > 0) {
        printf("[tcpwatch] wrote %d attacker profile(s) to logs/ip/\n", snap_count);
    }
}

void ap_cleanup(void)
{
    pthread_mutex_lock(&ap_lock);
    memset(profiles, 0, sizeof(profiles));
    pthread_mutex_unlock(&ap_lock);
    pthread_mutex_destroy(&ap_lock);
}
