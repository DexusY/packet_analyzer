"""
Integration tests for flood-type and injection-type detectors.

These tests use hping3 and scapy from the attacker container to generate
high-volume or crafted traffic patterns that tcpwatch should detect.

Detectors tested:
  - syn_flood       (hping3 SYN flood)
  - ack_flood       (hping3 ACK flood)
  - synack_flood    (scapy SYN+ACK reflection)
  - rst_injection   (scapy repeated RST)
  - fin_injection   (scapy repeated FIN)
  - sockstress      (scapy zero-window ACK)
  - session_hijack  (scapy TTL/window/SEQ anomalies)
"""

import time

from conftest import ATTACKER_IP, TARGET_IP, alerts_contain, run_attack


class TestSynFlood:
    """SYN flood — should trigger syn_flood detector."""

    def test_syn_flood_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("syn_flood.sh", TARGET_IP, "80", "5", timeout=30)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "syn_flood", dst_ip=TARGET_IP), (
            f"syn_flood alert not found. Got alerts: {alerts}"
        )


class TestAckFlood:
    """ACK flood — should trigger ack_flood detector."""

    def test_ack_flood_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("ack_flood.sh", TARGET_IP, "80", "5", timeout=30)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "ack_flood", dst_ip=TARGET_IP), (
            f"ack_flood alert not found. Got alerts: {alerts}"
        )


class TestSynAckFlood:
    """SYN+ACK reflection flood — should trigger synack_flood detector."""

    def test_synack_flood_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("synack_flood.sh", TARGET_IP, "80", "500", timeout=30)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "synack_flood", dst_ip=TARGET_IP), (
            f"synack_flood alert not found. Got alerts: {alerts}"
        )


class TestRstInjection:
    """RST injection — should trigger rst_injection detector."""

    def test_rst_injection_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("rst_injection.sh", TARGET_IP, "80", "20", timeout=30)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "rst_injection", src_ip=ATTACKER_IP), (
            f"rst_injection alert not found. Got alerts: {alerts}"
        )


class TestFinInjection:
    """FIN injection — should trigger fin_injection detector."""

    def test_fin_injection_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("fin_injection.sh", TARGET_IP, "80", "20", timeout=30)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "fin_injection", src_ip=ATTACKER_IP), (
            f"fin_injection alert not found. Got alerts: {alerts}"
        )


class TestSockstress:
    """Sockstress — should trigger sockstress detector."""

    def test_sockstress_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("sockstress.sh", TARGET_IP, "80", "50", timeout=30)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "sockstress", src_ip=ATTACKER_IP), (
            f"sockstress alert not found. Got alerts: {alerts}"
        )


class TestSessionHijack:
    """Session hijack — should trigger session_hijack detector."""

    def test_session_hijack_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("session_hijack.sh", TARGET_IP, "80", timeout=30)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "session_hijack"), (
            f"session_hijack alert not found. Got alerts: {alerts}"
        )
