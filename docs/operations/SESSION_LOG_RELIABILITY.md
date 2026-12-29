# Session Log reliability and performance validation

**Date:** 29 December 2026. Baseline checkout: `90cd0f9`.
Validation used synthetic data, a disposable PostgreSQL 16 cluster on loopback, and
the existing application test suite. No production RADIUS data, device credentials,
deployment services or live VAULT database were accessed for testing.

## Changes

- Ingestion no longer discards a parsed login/logout merely because another event of
  the same kind arrived within five seconds. Session reconstruction reconciles
  duplicate observations against explicit boundaries, including out-of-order
  accounting Stops and overlapping logins.
- Indexed chronological matching replaces repeated scans of the same account's
  entire login history. Accounting start/stop and source information keep confirmed
  long-lived sessions intact, including starts outside the report's look-back.
- Active-session candidates are reconstructed by complete identity batches rather
  than an arbitrary recent event/row cap. Report pages and counts cover the full
  matching snapshot; unavailable source coverage is explicit in reports.
- PostgreSQL atomic, sorted, batched upserts replace per-device counter queries.
  Automatic NAS naming is batched while preserving manual names and audit records.
- Per-device parsing capacity is configurable via `DBMS_SYSLOG_RATE_PER_SECOND`
  (default 2,000 messages/s; zero disables the **per-device** bound only).
  The global capacity and bounded audit/alarm reserve protect the receiver.
  Allowed ordinary messages are counted even under rate pressure; skipped
  classification/backlog losses remain visible in the dropped counter.
- BDCOM retains its own identity for compatible Cisco messages. Added conservative
  administrative authentication handlers for V-SOL, TP-Link Omada Controller and
  Dell SmartFabric OS10. Existing vendor parsers remain supported. NAS vendor
  choices include Omada and Dell.

## Reproduced benchmark results

| Workload | Baseline / reported | Tested result |
| --- | ---: | ---: |
| 1,000 same-account RADIUS sessions (pure session assembly) | 0.3136 s | 0.0178 s |
| 2,000 same-account RADIUS sessions (pure session assembly) | 1.2054 s | 0.0373 s |
| 4,000 same-account RADIUS sessions (pure session assembly) | 5.6874 s | 0.0741 s |
| 3,000 devices + 50,178 refused logins (PostgreSQL report build) | user reported 1.40 s | 1.089 s |
| First and last report page (same scale test) | user reported 0.015 s | 0.015 s |
| 4,326 sessions incl. 4,000 busy-account and 325 active rows (complete PG report) | — | 0.896 s |
| 1,000 device counter flush | user reported 2,000 SQL queries | 4 SQL statements incl. transaction/savepoint overhead |
| 1,000 first-time NAS names + counters | — | 4 default + 6 RADIUS SQL statements |
| 1,000 ordinary messages + 4 rapid MikroTik auth transitions | — | 1,004 counted, 4 events, 2 sessions, 0 receiver drops |
| 2,500 ordinary messages, per-device cap disabled | — | 2,500 counted, 0 receiver drops |

Times are observed on the test host, not deployment guarantees. Pure assembly and
end-to-end database timings measure different paths. Existing test workload
`VAULT_SESSION_SCALE_DEVICES=3000` tests report pagination; the additional
real-PostgreSQL regression tests 4,000 sequential RADIUS sessions, 325 open sessions,
and a closed session that started four days earlier and has a recorded command.

## Validation and known boundaries

- Full unit discovery: 738 tests run, 7 skipped, no failures.
- Full integration suite: 190 tests passed on disposable PostgreSQL; final combined
  session/receiver regression: 27 tests passed on the final combined code.
- Clean architecture and migration consistency checks passed. No database migration
  is required by this patch.
- All 11 vendor labels exercise the rapid-cycle session core regression. Parser
  fixtures are synthetic/anonymized. The new V-SOL and Omada handlers are limited to
  explicit admin authentication formats; standalone JetStream, V-SOL firmware-specific
  remote command logging, and Dell variants outside tested OS10 PAM auth formats
  need sanitized real captures before production sign-off. See
  `tests/unit/commandlog/test_additional_vendor_parsers.py` for supported examples.
- This is not an unconditional exactly-once delivery guarantee. UDP loss, device-side
  logging omissions, unrecognized proprietary formats, transport duplicates,
  process failure or sustained overload/DB outages can still make coverage incomplete.
  The receiver intentionally counts ordinary non-audit syslog and stores a redacted
  diagnostic sample rather than archiving every raw message. For raw archival,
  use a separately designed retention/collector policy. Never infer unobserved
  commands or guarantee source attribution for indistinguishable concurrent sessions
  without accounting identifiers.
- Use device-side TCP syslog where supported, configure appropriate accounting
  Start/Stop/Interim-Update messages, and monitor receiver heartbeat, dropped count
  and report coverage. Do not disable global storm protection in production.
- Review and merge this branch, then test real device firmware in a staging
  environment before any deployment/restart. Existing deployment remains unchanged.
