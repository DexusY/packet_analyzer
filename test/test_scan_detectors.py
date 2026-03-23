"""
Integration tests for scan-type detectors.

Each test launches an nmap scan from the attacker container against the target,
waits for tcpwatch to process the traffic, then checks the log for the
expected alert module.

Detectors tested:
  - port_scan  (nmap -sS, SYN scan to many ports)
  - fin_scan   (nmap -sF, bare FIN to many ports)
  - xmas_scan  (nmap -sX, FIN+PSH+URG to many ports)
  - ack_scan   (nmap -sA, bare ACK to many ports)
"""

import time

from conftest import ATTACKER_IP, TARGET_IP, alerts_contain, run_attack


class TestPortScan:
    """SYN scan — should trigger port_scan detector."""

    def test_syn_scan_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("syn_scan.sh", TARGET_IP)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "port_scan", src_ip=ATTACKER_IP), (
            f"port_scan alert not found. Got alerts: {alerts}"
        )


class TestFinScan:
    """FIN scan — should trigger fin_scan detector."""

    def test_fin_scan_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("fin_scan.sh", TARGET_IP)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "fin_scan", src_ip=ATTACKER_IP), (
            f"fin_scan alert not found. Got alerts: {alerts}"
        )


class TestXmasScan:
    """XMAS scan — should trigger xmas_scan detector."""

    def test_xmas_scan_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("xmas_scan.sh", TARGET_IP)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "xmas_scan", src_ip=ATTACKER_IP), (
            f"xmas_scan alert not found. Got alerts: {alerts}"
        )


class TestAckScan:
    """ACK scan — should trigger ack_scan detector."""

    def test_ack_scan_detected(self, tcpwatch):
        proc, get_alerts = tcpwatch

        run_attack("ack_scan.sh", TARGET_IP)
        time.sleep(3)

        alerts = get_alerts()
        assert alerts_contain(alerts, "ack_scan", src_ip=ATTACKER_IP), (
            f"ack_scan alert not found. Got alerts: {alerts}"
        )
