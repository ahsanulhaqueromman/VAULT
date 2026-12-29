# Duplicate IP candidates

IP/Subnet Search opens with the latest completed (or provisional) candidate
catalogue without requiring a search term. This is saved-configuration analysis,
not an active-device/IP conflict detector. It only indexes recognized enabled
assigned unicast interface addresses with a known VRF and verified backup
ownership; references, history, disabled addresses and unknown VRFs are not
duplicate candidates. Same VRF names are not proof of a shared routing domain;
VRRP/HSRP/anycast and separate networks can be intentional.

The web worker starts two minutes after VAULT starts. When idle it checks once
per minute, but while a backlog is building it sleeps only five seconds between
bounded batches. Each normal tick processes at most 200 owner groups or folder
events and 16 MiB of encrypted source file sizes, checking a five-second soft
deadline between sources. Source hashing/verification can involve multiple
passes; this is not a hard wall time or I/O bound. An over-budget source is
reported unavailable rather than blocking the remaining owners.

An initial scan, recovery after a journal gap, key/parser change, or the periodic
24-hour reconciliation builds a staged catalogue, retaining the previous
published result (explicitly stale until verified). Ordinary changes persist an
encrypted folder event. Pre-commit events remain queued through baseline
completion, and the auditor checks the publisher's PostgreSQL advisory lock
without waiting; a post-commit event covers ownership timing. Gap recovery
does not accept a plan while an existing publication transaction is in flight.
Each event re-evaluates the previous and new verified owner, chooses the newest
saved configuration across their aliases, and updates only their contributions
and affected duplicate groups transactionally. No unchanged fleet-wide
reconstruction is needed. Events are acknowledged only after committing the
catalogue update, so replay after a process crash is idempotent. Serialized
atomic marker changes link exact predecessor and successor generations to
authenticated folder events. A missing link cannot be absorbed by another
folder's update; the report stays stale and reconciles when the queue drains.
Queue limits, missing events, corruption, or ownership-log retention trigger reconciliation.
External/manual file or log changes that bypass VAULT can be detected on the
scheduled full pass; visible source evidence is verified on read. The counts
are saved-configuration observations, never proof of live fleet-wide absence.

An optional off-peak initial scan can be resumed by the installed service account:
```sh
sudo -u vault -H /opt/vault/.venv/bin/python /opt/vault/manage.py build_duplicate_audit --limit 200 --seconds 15
```
Run again when State=building. Use --reset only to discard a staged pass and
start over, keeping the last published snapshot. Do not run this against
production without authorization. Capacity limits (50,000 owner groups,
100,000 folders, 64 aliases per owner, 2,000,000 assignments, 2 GiB per
catalogue, a 128 MiB event journal and 25,000 assignments per source) are
surfaced as partial coverage; effective byte limits may be reached before the
assignment-count limit. Allow disk space for two catalogues during a full
reconciliation plus transient SQLite journals. No database migration is
required.

The derived SQLite files outside the backup folder use mode 0600, encrypted
authenticated evidence, and opaque keyed equality indexes. Equality/frequency
and numeric counts are visible to an at-rest observer, but plaintext IPs,
interface names and configuration lines are not written to the catalogue.
The recovery key and parser generation bind the catalogue; a key or parser
change invalidates it. An existing source must pass identity/hash verification;
if the per-page verification budget is exhausted, the source line link requests
the existing exact line digest check. The user can independently search all
backup versions via normal IP/Subnet Search.

## Port-state annotation

Each displayed candidate can show the existing IF-MIB administrative/operational
reading for its verified inventory owner management IP and matching interface.
Groups with at least two distinct ports marked Up appear first, followed by
the other groups. Within each tier, larger groups come first. Up interfaces
appear first in both the preview and the full group.

The worker updates this ordering from saved readings in batches of 200 duplicate
interfaces. It stores opaque keys for Up matches in the local catalogue. Sorting
across pages can lag a poll while the worker catches up. A change to the stored
order invalidates the old pagination token. The report rechecks displayed
rows and their backup evidence on each request and prioritizes verified Up
matches within that page. Neither step initiates SNMP. Known Cisco short/long
interface spellings may match without changing any slot/subinterface suffix. Ambiguous names,
unverified backup sources, disabled SNMP, absent/failed/newer replacement
evidence and readings older than the configured SNMP interval plus five minutes
are shown as Unknown, not guessed. The timestamp is the actual last successful
saved device port reading (or legacy row timestamp). This is context, not proof
of a present duplicate-IP conflict or real-time link state.

## Auto Duplicate IP candidates (SNMP)

This second report in **Configuration Backups → IP & Subnet Search** compares
recent SNMP observations across inventory devices. The existing backup report
continues to use saved configurations and known VRFs independently.

Apply migrations through `snmp.0010_scoped_ipv6` during the normal release and restart
the web and worker processes. The regular SNMP inventory sweep collects address
evidence for enabled devices with credentials. **Poll SNMP** on an individual
device also updates its evidence. **Refresh** reads the saved fleet report
without sending packets. The report is available to operators and admins.

- The read-only inventory client reuses the pinned target, credential context
  and IF-MIB port list. Extra reads share a three-second deadline and a
  96-datagram budget, with no per-port requests. Missing IP evidence leaves
  the health poll usable.
- [IP-MIB](https://www.rfc-editor.org/rfc/rfc4293.html) supplies local addresses.
  The primary table requires a preferred unicast IPv4 or IPv6 address, an active
  row when row status is exposed, and an exact same-poll interface index.
  An empty modern table permits the legacy IPv4 table with matching address
  and index columns. Missing and malformed mappings, loopback addresses,
  link-local, multicast and unspecified addresses are excluded from duplicate comparisons. The legacy
  table does not expose address type or preference.
- A VLAN interface, routed physical port, aggregate or subinterface owns only
  the addresses reported on its own index. [IEEE8023-LAG-MIB](https://mibs.observium.org/mib/IEEE8023-LAG-MIB/tables)
  attachment and actor/partner operational state provide member details.
  Active IF-MIB stack edges can identify a parent or member but cannot prove
  LACP synchronization. Contradictory attachments are omitted. The Port
  column shows just the interface that owns the IP. Member ports never
  inherit the aggregate address.
- The comparison uses the latest successful inventory poll per device, within
  the configured interval (15–360 minutes) plus five minutes. A failed or
  incomplete replacement poll removes previous address evidence. Devices
  without usable assignments do not contribute to the device coverage count.
  Poll times can differ across devices.
- Groups require matching canonical IP and SNMP context on at least two
  distinct inventory devices with distinct pinned agent addresses. Matching
  contexts, including unnamed contexts, do not establish a shared VRF or
  broadcast domain. Confirm the routing domain, redundancy and anycast design
  before treating a candidate as a conflict. Two or more Up interfaces take
  priority. Search and state filters retain all peers of a matching group.


## IP & Subnet Search

SNMP is the default source. Exact host queries return assigned interfaces,
including addresses seen only once. CIDR searches return assigned hosts
inside the block. Try `::/0` for all observed IPv6 addresses, `2001:db8:`
for the first two hextets, or `2001:db8::/48` for a network. Results use
the same freshness checks as the SNMP report, with Up interfaces first.
Choose **Backups** to search saved configurations, routes and ACLs.
Checking **Search every backup version** switches to backup history.

The SNMP poll verifies the IP-MIB prefix pointer against the interface,
address family and network. Legacy IPv4 masks must be contiguous. If the
device supplies no standard IPv6 address rows, the poll also checks
[IPv6-MIB](https://www.rfc-editor.org/rfc/rfc2465.html) for preferred
unicast addresses with a verified pointer to the lower IF-MIB interface.
IPv6 link-local addresses are searchable per port and excluded from
duplicate comparisons. An address with no verified mask appears without a
prefix. Apply migrations and allow an inventory poll to refresh saved data.
