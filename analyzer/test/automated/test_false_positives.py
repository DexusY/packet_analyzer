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

Each test class below covers one pattern from that scenario and asserts
that no alert is raised.
"""

import time

from conftest import TARGET_IP, alerts_contain, run_attack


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
