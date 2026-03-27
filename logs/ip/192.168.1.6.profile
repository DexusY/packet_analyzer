======================================================
  ATTACKER PROFILE: 192.168.1.6
======================================================

[IP Information]
  Address        : 192.168.1.6
  Classification : Private (192.168.0.0/16)

[OS Fingerprint]
  TTL observed   : 64
  TTL initial    : 64 (estimated)
  Hops estimated : 0
  Window size    : 592
  OS guess       : Linux/Unix (TTL=64)

[Timeline]
  First seen     : 2026-03-27 21:40:41
  Last seen      : 2026-03-27 21:42:56
  Duration       : 135 seconds
  Total packets  : 87637
  Total alerts   : 81984
  Alert frequency: 607.29 alerts/sec

[Severity Distribution]
  INFO           : 0
  LOW            : 0
  MEDIUM         : 14424
  HIGH           : 28800
  CRITICAL       : 38760

[Attack Types]
  ack_flood        : 81984 alerts  (first: 2026-03-27 21:40:52  last: 2026-03-27 21:41:15)

[Targeted Services]
  port 443    HTTPS             [Web]  hits: 81984

[Likely Attack Goal]
  Primary target category: Web
  Assessment: targeting web servers (HTTP/HTTPS)

[Attack Pattern Analysis]
  Pattern: Focused attack — single method, narrow target
  Intensity: Very high (>100 alerts/sec) — likely automated tool

======================================================
