# Syslog durability and capacity
The production `vault-syslog` receiver now checkpoints parsed audit/alarm events
and bounded redacted source stats to `DBMS_DATA/syslog-spool`. PostgreSQL delivery
is FIFO per receiver. A receipt keyed by the stable local spool stream ID and
monotonically increasing batch sequence is committed in the same database
transaction as events, alarm state, counters and loss history. If a process stops
after PostgreSQL commit and before local deletion, replay is a no-op. A sequence
gap fails closed (e.g. an unreconciled DB restoration); preserve the spool and
investigate before resuming. Two processes cannot share the same local spool. Upgrade applies additive migration
`commandlog 0013_syslogspoolcheckpoint`; existing command history is not changed.

## Sizing
Defaults remain compatible: 4,000 persistent TCP connections total and four per
IP, 10,000 distinct counter sources per window, 2,000 messages/s per device
(configurable), 50,000/s global classification limit, bounded reserves. Admission
and recent-TCP lookup use per-IP counts, avoiding an O(N) scan on each connection.
Aggregate uncompleted TCP frame memory is bounded at 128 MiB; a connection that
exceeds the shared remaining budget is closed and counted as dropped. Recent
TCP identities are bounded at 120,000; at exhaustion UDP is refused until an
untracked recent identity could no longer qualify (24h), with a service journal
error; this fails closed rather than incorrectly accepting UDP copies.

- `DBMS_SYSLOG_TCP_TOTAL`: 1–60,000; e.g. 30,000 senders require at least 30,512
  descriptors plus kernel socket memory. The production receiver refuses an
  explicit cap exceeding its soft FD limit minus 512. Use a reviewed systemd
  drop-in for `vault-syslog.service` (e.g. `LimitNOFILE=40000` for 30,000);
  measure actual socket memory, load and logger rate on the test server before
  increasing. The existing 8,192 unit limit is unchanged.
- `DBMS_SYSLOG_STATS_SOURCES`: 1–100,000; for 30,000 unique simultaneous
  source addresses, set sufficiently high and test. Allows distinct source
  counting and per-second tracking without an unbounded map.
- `DBMS_SYSLOG_SPOOL_MIB`: main SQLite data file cap, default 256 MiB,
  valid 16–4,096 MiB. Reserve at least twice that amount plus normal filesystem
  headroom for its transient rollback journal. A lower cap than an existing
  spool file is refused rather than deleting evidence. `0` explicitly selects
  volatile (legacy) receiver mode. It is not silently selected on a disk or
  permissions error.

Example staging configuration—not a blanket deployment recommendation:

    DBMS_SYSLOG_TCP_TOTAL=32000
    DBMS_SYSLOG_STATS_SOURCES=35000
    DBMS_SYSLOG_SPOOL_MIB=512

For 30,000 devices, consider partitioned collectors/relay(s) by management network,
and authenticated/TLS-capable relays where supported. A local counter/admission
benchmark cannot demonstrate 30,000 live persistent sockets or sustained wire
throughput. The receiver still performs bounded DB replay in the socket loop; a
slow server, fsync, kernel buffer pressure or client-side storm can stall it.

## Recovery and security
- Use local persistent storage, not tmpfs, for `DBMS_DATA`. Spool directory and
  files are private to the service account (0700/0600 on Linux). Protected
  owner-only access is required; never expose spool files, copy while active, or
  remove them to resolve an outage. The spool contains redacted parsed commands,
  normalized alarms and source counters, not raw packets. Encrypt the data disk
  at rest where required.
- Checkpoint small batches at approximately 0.5 s in a healthy process, or 500
  parsed events/alarms or 1,000 distinct stat sources sooner. Checkpointing continues
  during PostgreSQL exponential backoff. A graceful service stop checkpoints the
  remaining buffered rows, with pending durable rows replayed on next startup.
- DB downtime does not erase committed local batches while the disk budget holds.
  If the local disk cannot accept further batches, bounded emergency memory keeps
  the oldest 20,000 events and 20,000 alarms; newest overflow is counted as loss.
  Small durable overflow/rejection counters are reserved in the spool where possible,
  then included transactionally in later delivery. If disk itself is unavailable,
  the journal reports the failure and the counters may remain volatile.
- Monitor receiver heartbeat, drop counters, spool file pressure/service messages,
  PostgreSQL latency and disk/RAM. The main file reuses freed pages and need not
  shrink after backlog clears. Replayed hardware alert emails and NAS naming are
  best effort after commit; database audit/alarm records are the durable truth.
- This is **not** an exactly-once wire-delivery guarantee. Packets lost by UDP,
  kernel buffers, device omission, protocol retransmission, uncheckpointed RAM,
  severe outage/disk loss, or exhaustion of bounded buffers cannot be recreated.
  A server migration or DB restoration needs separate spool coordination: drain
  the old receiver before export and do not attach a live copy of its stream.
  Partition receiver sources to avoid independent observations with no global order.
- A receiver cold-start with an unavailable NAS/RADIUS directory cannot know its
  allowed sources; it continues to fail closed until the allowlist can be read.
- Continue exact source allowlists where possible, management network isolation,
  anti-spoofing and approved transport configuration. Plain TCP/UDP is not
  cryptographic sender authentication or encryption.

Tests cover restart/outage replay, atomic receipt deduplication, failed DB
transaction rollback, bounded disk, private files, and synthetic 30,000-source/
connection accounting. Production routers and services are not needed for these
tests. Real vendor/firmware coverage, socket load and disk throughput still need
a controlled staging test before increasing production capacities.
