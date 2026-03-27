======================================================
  ATTACKER PROFILE: 142.251.98.207
======================================================

[IP Information]
  Address        : 142.251.98.207
  Classification : Public

[OS Fingerprint]
  TTL observed   : 122
  TTL initial    : 128 (estimated)
  Hops estimated : 6
  Window size    : 65535
  OS guess       : Windows

[Timeline]
  First seen     : 2026-03-27 21:40:51
  Last seen      : 2026-03-27 21:42:00
  Duration       : 69 seconds
  Total packets  : 162944
  Total alerts   : 246352
  Alert frequency: 3570.32 alerts/sec

[Severity Distribution]
  INFO           : 0
  LOW            : 0
  MEDIUM         : 69355
  HIGH           : 87216
  CRITICAL       : 89781

[Attack Types]
  ack_flood        : 133105 alerts  (first: 2026-03-27 21:40:52  last: 2026-03-27 21:41:16)
  session_hijack   : 113247 alerts  (first: 2026-03-27 21:40:53  last: 2026-03-27 21:41:16)

[Targeted Services]
  port 41238  unknown           [Application]  hits: 246352

[Likely Attack Goal]
  Primary target category: Application
  Assessment: targeting Application services

[Attack Pattern Analysis]
  Pattern: Multi-vector — multiple methods, narrow target
  Intensity: Very high (>100 alerts/sec) — likely automated tool

======================================================
