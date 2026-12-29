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
