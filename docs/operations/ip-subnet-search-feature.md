# IP search and conflict analysis on the testing branch

Use a disposable PostgreSQL database with the normal VAULT environment.
Apply migrations through `snmp.0016_conflict_inventory`. Refresh static files
and restart the test web process and existing background worker. No additional
daemon or network writer is needed. The first pass builds the index incrementally.

## Search scope

Enter a host, CIDR or partial IP. The search reads indexed database evidence.
It checks interface hosts from the latest valid SNMP reading only, along
with overlapping prefixes, next hops, exact address ranges and IPv4 wildcard
masks, including masks with non-contiguous bits. Backdated or absent SNMP
interface bindings cannot fall back to configuration backups. This applies
to suggestions, search results and automatic duplicate analysis. Route,
BGP and policy references remain searchable from the latest valid backups.
Use **References** for ACLs, firewall objects and rules, prefix lists, route
policies and NAT. BGP includes configured networks and peers as well as
observed forwarding entries. **Configuration** expands a masked source line
where one is available. Times are shown in Bangladesh time.

The initial list separates default routes into **Default routes** so thousands
of /0 rows cannot precede an exact hit. An explicit /0 query includes them
in the normal results. A matching next hop also remains in the normal list.
Whole-address-space references (such as prefix-list 0.0.0.0/0 and ::/0)
are separately available in **Broad policies**, outside All and References
for non-/0 searches. Restricted wildcard/range entries are not treated as
catch-alls. Explicit IOS-style prefix-list rules distinguish queried-prefix
matches and more-specific scope using ge/le bounds from the masked indexed
line; this is individual rule evidence, not full policy evaluation.
No original backup modifications or reindexing are needed for this change.
Configured routes and installed entries are separate observations, even for
identical destinations. The forwarding MIB cannot establish every BGP path or
prove advertisement to a particular peer. A missing match never proves that
an IP is free.

The parser recognizes common IOS, NX-OS, ASA, EOS, BDCOM, VRP and Comware
commands, Junos set paths and selected hierarchical blocks, RouterOS exports,
and selected FortiOS interface, address, policy, VIP and routing blocks.
Coverage varies by command and platform. Unrecognized statements, inherited
configuration, dynamic policy evaluation and vendor-specific extensions can
produce gaps. An indexed backup means at least one recognized occurrence.
For unsupported syntax, inspect **Configuration Backups → Search file contents**.
Do not infer ownership from free text.

## Collection and resource limits

- The worker inspects up to 100 changed recovery points per pass, every 30
  seconds after the previous pass finishes. Only the latest successful
  device-bound recovery point is eligible. Identity, file, timestamp, folder
  collisions, replacement and integrity state are checked. Unbound files,
  old versions, invalid checksums and authentication failures are excluded.
  Legacy snapshots without checksum sidecars remain readable. Valid configuration
  backups are no longer rejected based on the former 32 MiB file or 100,000-row
  indexing cutoffs. Parsed evidence is staged in a private temporary file and
  inserted in 500-row database batches; publication remains atomic. The snapshot
  encryption/authentication format and compressed-envelope integrity safeguards
  are unchanged. Failed reads retry after 15 minutes.
- The reader supports plaintext, GZIP, authenticated v1 and GZIP-encrypted
  v2 snapshots. Existing files are read only. Compression on new writes
  defaults off. Indexed excerpts and descriptions are masked before publication.
  Treat the PostgreSQL index as sensitive operational data.
- The existing SNMP worker accepts one shared refresh request from the IP
  page. Claims use a database lease, a 64-device batch and up to five workers.
  Recent attempts remain subject to the existing retry interval. Disabled
  polling stays disabled. The normal address walk keeps its three-second,
  96-datagram fast path. When that budget is exhausted, a slower paced retry
  removes the fixed IP-MIB row cutoff (20-minute safety deadline).
- Read-only IP-FORWARD-MIB collection no longer refuses a route table because
  of its row count. It reads paced GETBULK pages (at most about ten requests
  per second per router), stages parsed records to disk and atomically
  publishes the complete validated snapshot. At most two route reads run
  concurrently, with per-request timeouts and a six-hour safety deadline.
  If a read fails or the advertised count changes, the result is incomplete,
  not a clean bill of health. Legacy routing tables are IPv4 only.
  Failed attempts wait at least 15 minutes. Firmware/MIB visibility, network
  availability, and unsupported vendor syntax can still limit evidence.
- Every 60 seconds after the prior pass, a database-locked worker evaluates
  all ownership evidence and publishes changed findings and summary counts
  atomically. Operator notifications reuse recent summaries. The report
  evaluates the same rules against the current database snapshot so that
  refreshed details cannot cite obsolete members. The background comparison
  remains active with SNMP disabled. See [risk rules](duplicate-ip-audit.md).

## Validation

Use the repository's unit, integration and browser test workflows against
isolated test databases. To run the separate scale fixture, first migrate
an empty loopback database whose name starts with `vault_scale_`. Then run
`python manage.py shell < tests/performance/ip_search_scale.py`.
The fixture creates 30,000 devices, 90,000 SNMP addresses, 90,000 installed
routes and 60,000 indexed backup rows. It expects the 15,000 backup-only
interface pairs to be excluded, one High Risk SNMP group and no ownership
from the repeated ACL. It measures database
search, grouping and automatic analysis. It does not simulate a fleet of live
routers or the time to collect and decrypt 30,000 real backups.

### Historical pre-SNMP-only test result

The historical run preceded the current SNMP-only interface rule. The isolated PostgreSQL 16 run used the fixture above. The benchmark measured
the first page of each query three times. The integration suite ran concurrently
during part of the benchmark. Times include database work and result hydration.

| Check | Result |
| --- | --- |
| IPv4 and IPv6 search across five sample queries | 1.04–2.68 seconds |
| Duplicate report, first 10 groups | 2.43–2.56 seconds |
| First background analysis and publication | 1.86 seconds |
| Published groups | 15,001 including one High Risk |
| Regression tests | 742 unit, 170 integration, 6 Chrome checks passed |

These timings describe the local synthetic run. They do not establish a
production throughput target. The browser checks cover the IP workflow and
responsive layouts with simulated API responses. Device collection and
multi-vendor parsing were tested with fixtures.


### SNMP-only interface regression (30,000 synthetic devices)

| Check | Result |
| --- | --- |
| Backup-only interface search | 0 matches |
| Search first page across five sample queries | 0.89–1.47 seconds |
| Duplicate report, first page | 1.66–1.68 seconds |
| Automatic background analysis | 1.22 seconds |
| Published groups | 1 High Risk; all 15,000 backup-only pairs excluded |
| Targeted regression | 31 integration and 4 Chrome checks passed |


### Large configuration and route regression
The isolated test indexed all 100,001 records from a configuration larger
than 32 MiB and retrieved its first and last route by IP. Mocked SNMP
walks exercised more than 5,000 route and IP-MIB rows. No live device
traffic was sent. Suffix-only IPv4 queries include literal backup route
and policy references; interface bindings remain SNMP-only.
