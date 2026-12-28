# IP search performance and indexed address suggestions

IP & Subnet Search checks saved configurations, newest first, with
historical fallback when needed. The default UI search (`direct`) matches a
specific IP or the addresses and subnets inside a CIDR. A broader ACL or
default route alone cannot hide an older match. A next hop inside the block
still matches. **Include broader networks** runs a new search (`auto`) that
also includes covering networks. Partial octets match address series only.

Matching networks are shown separately from direct matches. The summary
shows up to 12 examples, prioritizing recent, enabled, specific networks.
An ACL, route or subnet covering an IP does not establish its assignment.
**Search every backup version** includes older versions even if a newer
one already matched. Duplicate analysis is available in latest-first mode.

Search never polls network devices. Encrypted
candidate sidecars only allow verified negative snapshots to skip original
decryption and parsing. Positive, missing, stale, oversized, or unreadable
indexes use the original authorized search path. The first unindexed search
can remain slow; broad result-heavy queries still need to process their data.

## Automatic setup

The background service in `manage.py serve` or `manage.py run_background`
starts an all-version pass if the catalogue is missing, invalid or incomplete.
It repairs missing or outdated masked indexes and resumes from the last saved
cursor. Each batch examines up to 100 versions with a five-second soft target.
The worker waits five seconds between batches. Suggestions can appear during
the first pass. Typing queries the encrypted catalogue and returns up to 15
verified addresses without walking backup folders.

## Optional manual prewarm

Use the same service user, Python environment and application settings as
VAULT. Run one bounded batch at a time:

```sh
python manage.py build_ip_index --limit 200 --seconds 15
# If a continuation cursor is printed, repeat with --cursor <returned-cursor>.
python manage.py build_ip_suggestions --reset --limit 200 --seconds 15
# Repeat without --reset until CompletePass=True.
python manage.py build_ip_suggestions --limit 200 --seconds 15
```

The first command builds candidate evidence; the second builds an encrypted
catalogue from masked evidence in indexed versions, including historical
versions. Neither command changes original backups. Use a fresh full pass
after untracked manual file changes or significant gaps.
Deferred, oversized, unreadable or capacity-limited versions remain available
to the full search; suggestions are not an exhaustive inventory.

## Automatic refresh

Successful new snapshot saves and removals enqueue small encrypted source
events. The existing background service checks the queue once a minute. It
processes at most 32 events per tick, with a five-second soft target checked
between events and a 4 MiB source budget. Full batches trigger a follow-up
after five seconds. A nonblocking lock prevents simultaneous refresh. The
worker verifies source data and repairs missing candidate indexes. The
encrypted catalogue is atomically replaced once per batch (not per backup).
A queue event is acknowledged only after the catalogue write succeeds.
Replay is idempotent; removal of one source preserves other observed
versions. Corrupt derivative queues are quarantined once, and the next
full prewarm restores coverage potentially lost with the queue.

The catalogue is capped at 100,000 unique addresses, 50,000 source versions,
250,000 address-to-source associations, 22 MiB estimated plaintext and
32 MiB encrypted file; these are suggestion limits, not search limits.
After automatic delta maintenance the UI remains explicit that suggestion
coverage is partial, because a missed event or manual filesystem change
cannot be proven absent. Full search always independently checks eligible
backups. Suggestions are role-safe masked evidence even for administrators,
and each returned address has a still-valid source. Recovery keys protect
the derivative encrypted evidence; keep these application data files
private, just as the original backup tree.
