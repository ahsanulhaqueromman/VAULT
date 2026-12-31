# IP Search resource limits

IP Search reads current SNMP **interface assignments** and the latest bindable,
valid backup configuration. The backup index is **not** the routing information
base: learned dynamic BGP routes do not appear unless the backup has explicit
configuration evidence. Neither search nor reindexing polls network devices.

## Large configuration backups

The existing defaults remain safe for smaller deployments: 1,000,000 normalized
facts and 128 MiB uncompressed input. Configure the following on a measured,
larger server when a configuration exceeds those defaults:

- `DBMS_IP_BACKUP_MAX_FACTS` — 1,000–3,000,000 normalized facts per backup.
  A 2-million-fact input needs at least 2,000,000 here; policy/object expansion
  can yield more facts than configuration lines.
- `DBMS_IP_BACKUP_MAX_MIB` — 8–256 MiB of uncompressed configuration, default 128.
- `DBMS_IP_BACKUP_STAGE_MIB` — 64–4096 MiB combined provisional normalized
  rows and deferred interface-binding records, default 1024. Staging rolls
  over to private temporary files and stops if its budget is reached or the
  temporary filesystem has less than 256 MiB free at a periodic check.
  Set an appropriate OS temporary directory and leave separate room for the
  PostgreSQL index, WAL and existing backups.

These limits are hard upper bounds rather than a guarantee that every possible
configuration within them fits the server's memory or can be indexed quickly.
The authenticated backup envelope is checked before parsing; the whole source
snapshot must pass the budget and parse before any rows are published. If a
newer file fails, neither a partial result nor an older file's index is presented
as current. The original backup is unchanged. The existing single index worker
is retained. New files get priority over failed-file retries; limit failures
retry after one hour (ordinary interrupted indexing after fifteen minutes).
A worker yields between complete files after its batch time budget, but does
not cut a single large file in half.

IP Search's coverage object includes `backup_index_statuses` for current
unindexed files: `limit-size`, `limit-facts`, `limit-staging`,
`invalid-backup`, `failed`, `no-prefixes`, `not-indexed`, and
`invalid-recovery` (the current recovery point failed integrity verification).
Only the matching latest valid file can contribute indexed evidence; prior
failures/successes do not affect current coverage. Limit failures log the device
ID and fixed reason code, never configuration text.

## Search admission and deadline

- `DBMS_IP_SEARCH_CONCURRENT` — 1–8 simultaneous searches across app processes
  on the same PostgreSQL database; default 4.
- `DBMS_IP_SEARCH_PER_USER` — 1–global limit; default 2 per operator.
- `DBMS_IP_SEARCH_TIMEOUT_SECONDS` — 15–300 seconds; default 90.
- `DBMS_IP_SUGGEST_TIMEOUT_SECONDS` — 2–60 seconds; default 15.

Search admission uses nonblocking, transaction-scoped PostgreSQL advisory slots.
When busy the API returns HTTP 429; it does not queue requests in web worker
threads. The transaction-wide SQL deadline is applied as a shrinking PostgreSQL
statement timeout on each SQL statement. A stricter database-wide timeout is
respected. The API returns HTTP 503 with advice to narrow the query on timeout
and never returns partial evidence. No change is made to exact, partial,
IPv4/IPv6 subnet, route/BGP, default-route, or numeric sorting rules.

Before raising budgets, measure actual per-device configured facts, backup size,
search query latency, database disk/WAL, and concurrency in an isolated environment.
A count of millions of total fleet rows or a staging benchmark is not evidence
of production 30,000-device throughput.
