"""
Integration tests for UDP-based attack detectors.

These tests use hping3 (UDP flood), nmap (UDP scan), and scapy (amplification
attacks) from the attacker container to generate traffic that tcpwatch should
detect.

Detectors tested:
  - udp_flood                (hping3 UDP flood)
  - udp_port_scan            (nmap -sU scan)
  - dns_amplification        (scapy spoofed DNS responses)
  - ntp_amplification        (scapy spoofed NTP responses)
  - ssdp_reflection          (scapy spoofed SSDP responses)
  - memcached_amplification  (scapy spoofed memcached responses)
"""

import time

from conftest import ATTACKER_IP, TARGET_IP, alerts_contain, run_attack


class TestUdpFlood:
    """UDP flood — should trigger udp_flood detector."""

    def test_udp_flood_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("udp_flood.sh", TARGET_IP, "53", "5", timeout=30)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "udp_flood", dst_ip=TARGET_IP), (
            f"udp_flood alert not found. Got alerts: {alerts}"
        )


class TestUdpPortScan:
    """UDP port scan — should trigger udp_port_scan detector."""

    def test_udp_port_scan_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("udp_port_scan.sh", TARGET_IP, timeout=60)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "udp_port_scan", src_ip=ATTACKER_IP), (
            f"udp_port_scan alert not found. Got alerts: {alerts}"
        )


class TestDnsAmplification:
    """DNS amplification — should trigger dns_amplification detector."""

    def test_dns_amplification_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("dns_amplification.sh", TARGET_IP, "200", timeout=30)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "dns_amplification", dst_ip=TARGET_IP), (
            f"dns_amplification alert not found. Got alerts: {alerts}"
        )


class TestNtpAmplification:
    """NTP amplification — should trigger ntp_amplification detector."""

    def test_ntp_amplification_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("ntp_amplification.sh", TARGET_IP, "200", timeout=30)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "ntp_amplification", dst_ip=TARGET_IP), (
            f"ntp_amplification alert not found. Got alerts: {alerts}"
        )


class TestSsdpReflection:
    """SSDP reflection — should trigger ssdp_reflection detector."""

    def test_ssdp_reflection_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("ssdp_reflection.sh", TARGET_IP, "200", timeout=30)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "ssdp_reflection", dst_ip=TARGET_IP), (
            f"ssdp_reflection alert not found. Got alerts: {alerts}"
        )


class TestMemcachedAmplification:
    """Memcached amplification — should trigger memcached_amplification detector."""

    def test_memcached_amplification_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("memcached_amplification.sh", TARGET_IP, "100", timeout=30)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "memcached_amplification", dst_ip=TARGET_IP), (
            f"memcached_amplification alert not found. Got alerts: {alerts}"
        )
