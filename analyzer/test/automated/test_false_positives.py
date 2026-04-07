"""
False-positive regression tests — verify that legitimate traffic patterns
are NOT flagged as attacks.

Background: the session_hijack detector fires on a combination of:
  - TTL shift        (+3 pts if delta > TTL_SHIFT_MAX)
  - Window shift     (+2 pts if window changed by WIN_SHIFT_RATIO or more)
  - SEQ anomaly      (+4 pts for backward/far-ahead sequence numbers)
  - Alert threshold  = 8

Before the fixes, all three could be triggered by a normal CDN download
(e.g. apt install from Ubuntu/Canonical servers):
  - CDN anycast routing shifts TTL by 4-10 hops mid-connection    (+3)
  - TCP slow-start grows the receive window 4x or more             (+2)
  - Any retransmit pushes SEQ behind the high-water mark           (+4)
  - Total 9 > 8 → false alarm

After the fixes:
  - TTL_SHIFT_MAX raised 3 → 10  (CDN jitter ≤ 10 hops: 0 pts)
  - Window shift only fires on SHRINKAGE (slow-start growth: 0 pts)
  - A single retransmit still scores 4 pts — below threshold(8) alone

Each test class below covers one pattern and asserts that no alert is raised.
"""

import time

from conftest import ATTACKER_IP, TARGET_IP, alerts_contain, run_attack


class TestSessionHijackFalsePositives:
    """Legitimate TCP patterns that must NOT trigger session_hijack."""

    def test_cdn_download_no_alert(self, tcpwatch):
        """
        Full CDN download scenario: TTL shifts 6 hops mid-stream, receive
        window grows via slow-start, one normal retransmit.

        Score breakdown (post-fix):
          TTL delta 6  ≤ TTL_SHIFT_MAX(10)  → 0 pts
          Window growth (never shrinks)      → 0 pts
          1 retransmit                       → 4 pts
          Total 4 < threshold(8)             → no alert expected
        """
        proc, get_alerts = tcpwatch

        run_attack("cdn_download_sim.sh", TARGET_IP, "80", timeout=15)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "session_hijack"), (
            "session_hijack fired on legitimate CDN download traffic "
            f"(TTL jitter + slow-start + retransmit). Alerts: {alerts}"
        )

    def test_tcp_window_growth_no_alert(self, tcpwatch):
        """
        TCP slow-start window growth in isolation: window grows ~11x from the
        baseline (5840 → 65535).  This would have scored +2 with the old check
        (hi/lo ≥ WIN_SHIFT_RATIO=4), but is now correctly ignored because the
        window is only ever growing, never shrinking.

        Score breakdown (post-fix):
          TTL anomaly:  0 pts  (TTL constant)
          Window shift: 0 pts  (only growth — no shrinkage detected)
          SEQ anomaly:  0 pts  (monotonically increasing)
          Total 0 < threshold(8) → no alert expected
        """
        proc, get_alerts = tcpwatch

        run_attack("tcp_window_growth_sim.sh", TARGET_IP, "80", timeout=15)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "session_hijack"), (
            "session_hijack fired on normal TCP slow-start window growth. "
            f"Alerts: {alerts}"
        )

    def test_cdn_ttl_jitter_no_alert(self, tcpwatch):
        """
        CDN/anycast TTL jitter in isolation: TTL oscillates between 52 and 60
        on the same connection (max delta = 8 hops).  With the old limit of
        TTL_SHIFT_MAX=3 this scored +3 on almost every CDN packet.  With the
        new limit of 10 the score stays at 0 throughout.

        Score breakdown (post-fix):
          TTL delta max 8  ≤  TTL_SHIFT_MAX(10)  → 0 pts
          Window shift: 0 pts  (window constant)
          SEQ anomaly:  0 pts  (SEQ advances)
          Total 0 < threshold(8) → no alert expected
        """
        proc, get_alerts = tcpwatch

        run_attack("cdn_ttl_jitter_sim.sh", TARGET_IP, "80", timeout=15)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "session_hijack"), (
            "session_hijack fired on CDN/anycast TTL jitter within the "
            f"allowed 10-hop range. Alerts: {alerts}"
        )


class TestSynFloodFalsePositives:
    """High SYN rate with matching ACKs (ratio >= 0.2) must NOT trigger syn_flood."""

    def test_syn_with_high_ack_ratio_no_alert(self, tcpwatch):
        """
        Sends ~250 SYNs interleaved with ~84 ACKs to the same endpoint in one
        burst.  ACK/SYN ratio ≈ 0.34 >= completion_ratio(0.2).

        syn_flood fires only when BOTH conditions hold:
          (1) syn_count >= threshold(200)  ← met
          (2) ack_count/syn_count < completion_ratio(0.2)  ← NOT met (ratio=0.34)

        Since condition (2) is false, no alert should be raised.
        """
        proc, get_alerts = tcpwatch

        run_attack("syn_flood_fp_sim.sh", TARGET_IP, "80", timeout=15)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "syn_flood"), (
            "syn_flood fired on traffic with ACK/SYN ratio 0.34 >= threshold 0.2. "
            f"Alerts: {alerts}"
        )


class TestFinScanFalsePositives:
    """Normal TCP FIN+ACK teardown to many ports must NOT trigger fin_scan."""

    def test_fin_ack_teardown_no_alert(self, tcpwatch):
        """
        Sends FIN+ACK (flags=0x11) to 25 different destination ports.
        fin_scan uses an exact flag match: flags == TCP_FIN (0x01).
        FIN+ACK (0x11) != bare FIN (0x01), so these packets are never counted
        by the fin_scan detector regardless of how many ports are touched.
        """
        proc, get_alerts = tcpwatch

        run_attack("fin_ack_teardown_sim.sh", TARGET_IP, timeout=10)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "fin_scan", src_ip=ATTACKER_IP), (
            "fin_scan fired on FIN+ACK teardown packets — only bare FIN (0x01) "
            f"should match. Alerts: {alerts}"
        )


class TestRstInjectionFalsePositives:
    """RST count below threshold must NOT trigger rst_injection."""

    def test_rst_below_threshold_no_alert(self, tcpwatch):
        """
        Sends 4 RST packets on the same src→dst:port flow.
        rst_injection threshold = 5 RSTs in a 3 s window.
        4 RSTs represents legitimate scenarios such as a port-unreachable RST
        burst or transient network reset.  Count 4 < threshold(5) → no alert.
        """
        proc, get_alerts = tcpwatch

        run_attack("rst_below_threshold_sim.sh", TARGET_IP, "80", timeout=10)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "rst_injection", src_ip=ATTACKER_IP), (
            "rst_injection fired with only 4 RST packets (threshold=5). "
            f"Alerts: {alerts}"
        )


class TestFinInjectionFalsePositives:
    """FIN count below threshold must NOT trigger fin_injection."""

    def test_fin_below_threshold_no_alert(self, tcpwatch):
        """
        Sends 4 FIN+ACK packets on the same src→dst:port flow.
        fin_injection uses a bitmask check (flags & TCP_FIN), so FIN+ACK counts.
        fin_injection threshold = 5 FINs in a 3 s window.
        4 FINs is within normal graceful-shutdown retransmit range.
        Count 4 < threshold(5) → no alert.
        """
        proc, get_alerts = tcpwatch

        run_attack("fin_below_threshold_sim.sh", TARGET_IP, "80", timeout=10)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "fin_injection", src_ip=ATTACKER_IP), (
            "fin_injection fired with only 4 FIN packets (threshold=5). "
            f"Alerts: {alerts}"
        )


class TestSockstressFalsePositives:
    """Low zero-window ratio must NOT trigger sockstress."""

    def test_low_zero_window_ratio_no_alert(self, tcpwatch):
        """
        Sends 25 zero-window ACKs + 40 normal ACKs to the same endpoint.
        sockstress fires only when BOTH conditions hold:
          (1) zero_win_count >= threshold(20)  ← met (25 >= 20)
          (2) zero_win_count/ack_count >= completion_ratio(0.8)  ← NOT met

        zero_win/ack ratio = 25/65 ≈ 0.38 < 0.80.
        This simulates a legitimate receiver under genuine but transient memory
        pressure — it occasionally sends window=0 but not overwhelmingly so.
        """
        proc, get_alerts = tcpwatch

        run_attack("sockstress_fp_sim.sh", TARGET_IP, "80", timeout=10)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "sockstress", src_ip=ATTACKER_IP), (
            "sockstress fired with zero-window ratio 0.38 (threshold=0.80). "
            f"Alerts: {alerts}"
        )


class TestUdpFloodFalsePositives:
    """UDP packet count just below threshold must NOT trigger udp_flood."""

    def test_udp_below_flood_threshold_no_alert(self, tcpwatch):
        """
        Sends 490 UDP packets to the same dst_ip:dst_port endpoint.
        udp_flood threshold = 500 packets per 1 s window.
        490 < 500 → no alert.
        """
        proc, get_alerts = tcpwatch

        run_attack("udp_below_threshold_sim.sh", TARGET_IP, "53", timeout=10)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "udp_flood", dst_ip=TARGET_IP), (
            "udp_flood fired with only 490 UDP packets (threshold=500). "
            f"Alerts: {alerts}"
        )


class TestDnsAmplificationFalsePositives:
    """Small DNS responses (payload < 64 B) must NOT trigger dns_amplification."""

    def test_small_dns_responses_no_alert(self, tcpwatch):
        """
        Sends 200 UDP packets from src port 53 with a 30-byte payload.
        dns_amplification requires payload_len >= DA_MIN_PAYLOAD(64 B).
        Responses to simple A/AAAA queries are typically 30–60 bytes and
        represent normal, non-amplified DNS traffic.
        30 < 64 → packets never enter the counter → no alert regardless of count.
        """
        proc, get_alerts = tcpwatch

        run_attack("small_dns_responses_sim.sh", TARGET_IP, "200", timeout=15)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "dns_amplification", dst_ip=TARGET_IP), (
            "dns_amplification fired on 30-byte DNS responses (DA_MIN_PAYLOAD=64 B). "
            f"Alerts: {alerts}"
        )


class TestNtpAmplificationFalsePositives:
    """Standard-size NTP responses (payload < 100 B) must NOT trigger ntp_amplification."""

    def test_small_ntp_responses_no_alert(self, tcpwatch):
        """
        Sends 200 UDP packets from src port 123 with a 48-byte payload.
        ntp_amplification requires payload_len >= NA_MIN_PAYLOAD(100 B).
        A standard NTPv4 response (mode 4) is exactly 48 bytes — legitimate
        time-synchronisation traffic that must not trigger an alert.
        48 < 100 → packets never enter the counter → no alert.
        """
        proc, get_alerts = tcpwatch

        run_attack("small_ntp_responses_sim.sh", TARGET_IP, "200", timeout=15)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "ntp_amplification", dst_ip=TARGET_IP), (
            "ntp_amplification fired on 48-byte NTP responses (NA_MIN_PAYLOAD=100 B). "
            f"Alerts: {alerts}"
        )


class TestSsdpReflectionFalsePositives:
    """Compact SSDP responses (payload < 100 B) must NOT trigger ssdp_reflection."""

    def test_small_ssdp_responses_no_alert(self, tcpwatch):
        """
        Sends 200 UDP packets from src port 1900 with an 80-byte payload.
        ssdp_reflection requires payload_len >= SR_MIN_PAYLOAD(100 B).
        A minimal UPnP SSDP 200 OK reply with a short location URL fits in
        ~80 bytes and represents legitimate UPnP device discovery traffic.
        80 < 100 → packets never enter the counter → no alert.
        """
        proc, get_alerts = tcpwatch

        run_attack("small_ssdp_responses_sim.sh", TARGET_IP, "200", timeout=15)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "ssdp_reflection", dst_ip=TARGET_IP), (
            "ssdp_reflection fired on 80-byte SSDP responses (SR_MIN_PAYLOAD=100 B). "
            f"Alerts: {alerts}"
        )


class TestMemcachedAmplificationFalsePositives:
    """Small memcached responses (payload < 100 B) must NOT trigger memcached_amplification."""

    def test_small_memcached_responses_no_alert(self, tcpwatch):
        """
        Sends 100 UDP packets from src port 11211 with a 50-byte payload.
        memcached_amplification requires payload_len >= MA_MIN_PAYLOAD(100 B).

        Count = 100 > threshold(50) ← count condition IS exceeded, making this
        a true edge case: the payload size guard alone prevents the alert.

        50 < 100 → packets never enter the counter → no alert despite high count.
        """
        proc, get_alerts = tcpwatch

        run_attack("small_memcached_responses_sim.sh", TARGET_IP, "100", timeout=15)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "memcached_amplification", dst_ip=TARGET_IP), (
            "memcached_amplification fired on 50-byte responses (MA_MIN_PAYLOAD=100 B). "
            f"Alerts: {alerts}"
        )


class TestUdpPortScanFalsePositives:
    """UDP probes to fewer ports than threshold must NOT trigger udp_port_scan."""

    def test_udp_below_scan_threshold_no_alert(self, tcpwatch):
        """
        Sends UDP probes to 15 unique destination ports from the attacker IP.
        udp_port_scan threshold = 20 unique ports in 5 s.
        Legitimate service discovery (checking 15 known UDP services such as
        DNS, NTP, SNMP, DHCP) stays well below the threshold.
        15 < 20 → no alert.
        """
        proc, get_alerts = tcpwatch

        run_attack("udp_port_scan_fp_sim.sh", TARGET_IP, timeout=10)
        time.sleep(2)

        alerts = get_alerts()
        assert not alerts_contain(alerts, "udp_port_scan", src_ip=ATTACKER_IP), (
            "udp_port_scan fired with only 15 unique ports (threshold=20). "
            f"Alerts: {alerts}"
        )
