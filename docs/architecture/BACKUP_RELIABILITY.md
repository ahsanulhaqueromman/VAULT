# Backup reliability: patient SSH, second pass and retry queue

Design spec for how VAULT takes a backup when devices are slow, busy or offline.
Goal: **every reachable device ends up with a complete backup**. Speed is secondary.

## The problem

Seen on a real run of 82 devices: 3–6 failed ("read timed out", "login failed") and the same devices
succeeded when started again a little later. Causes:

1. **One fixed timer.** A device had to deliver its whole configuration within 300 s, however it behaved.
   A slow but working device was cut off; a dead session held its worker for the full 300 s.
2. **Login bursts.** Up to 50 SSH logins started in the same second. Busy devices, full VTY lines and the
   AAA / RADIUS server behind the devices then answer late or reject the login.
3. **No automatic second try.** Only ping-offline devices of *scheduled* runs were retried; manual runs and
   temporary SSH failures waited for a person to press Retry.

## The design

### 1. Patient SSH session (infrastructure/backups/ssh_client.py)
- **Activity timer instead of a stopwatch.** While the device keeps sending data, VAULT keeps waiting.
  It gives up only when the device has been **silent** for `DBMS_COMMAND_IDLE_SECONDS` (default 180 s).
- **Safety ceiling** per device: `DBMS_COMMAND_TIMEOUT` (default 3600 s = 1 hour; was 300 s).
- **Patient login.** The SSH connect / login timeout is `DBMS_SSH_TIMEOUT` (30 s); a login that timed out is
  tried once more with **double** the time (a slow AAA login gets 60 s).
- **Paced logins.** New SSH logins start at most every `DBMS_LOGIN_SPACING` seconds (default 0.5 s), so 82
  devices do not knock on their AAA server at the same moment. When the parallel-session limit is the
  bottleneck (large inventories) this costs nothing.
- Nothing about saving changes: a backup is still written only when complete (all-or-nothing).

### Backup folder ownership

Each candidate folder, including names with an address or numbered suffix, is checked before
reading the latest snapshot. The database serializes the final ownership check when binding
a recovery point. The dashboard excludes folders referenced by multiple current devices.
For legacy conflicts, compare the device addresses and collection logs before restoring files.
Run a fresh backup of each affected device and verify its new recovery point. Existing files
are left in place.

### 2. Every failure gets a kind
| Kind | Examples | What happens |
|---|---|---|
| `offline` | no ping reply | retry queue: checked by ping every minute; SSH backup as soon as it answers |
| `transient` | connect / read timeout, device silent, session closed, SSH banner error | second pass, then retry queue with back-off |
| `auth` | login rejected | second pass only once more (an overloaded AAA can reject); then retry queue **once** — never more, so no account lock-out |
| `permanent` | host key changed, command rejected, no privilege, wrong address, old SSH algorithms, username blocked by the login guard, configuration much smaller than the last one | no automatic retry: needs a person; shown in Backup Jobs |

**Login guard (shared AAA accounts).** Many networks use one TACACS+ / RADIUS account on every device. With a
wrong saved password, each device would add rejected logins on that one account until the AAA server locks it
(and Cisco `login block-for` blocks the device for everyone). So, in each job and per username: until the
username has logged in once, only one login with it runs at a time; after `DBMS_AUTH_REJECT_LIMIT` (3)
rejections and no success it is not used again in that job. The remaining devices fail at once without a login,
and the rejected ones become `permanent` (no retry in 15 minutes). A username that logged in somewhere is fine;
later rejections are about one device and block nothing else (domain/backups/login_guard.py).

**Smaller configuration guard.** A reply can look like a configuration and still be incomplete (a login without
full privilege, a wrong view, a session that ended early). A configuration smaller than
`DBMS_SHRINK_GUARD_PERCENT` (50) % of the last saved one (when that one has at least 2,000 characters) is not
saved. Manual jobs, single-device retries and forced SSH use the same guard. Empty, binary and
pager-ended replies are always rejected.

For an independently confirmed reduction, an administrator can select one visible device in **Device
Inventory**, after a failed collection, choose **Approve smaller config…** and type its management address. The option is hidden for normal successful, unchanged, and paused devices. Review the actual failure reason before using this action. VAULT records
`backup.shrink_approved` before dispatch. The approval applies only to the first pass for that device.
If needed, VAULT records `backup.shrink_applied` in the publication transaction. The previous file gets a
`.txt.keep` marker. Version limits, daily cleanup and `backup_retention` preserve that file and checksum.
Include the markers in recovery copies. Only deliberate deletion removes a protected version. Monitor
storage consumption, especially with frequent approved reductions.

### Snapshot verification

Migration `0006_recoverypoint` adds one reference per device. Existing devices start **Unknown**
until the next successful collection binds a specific file, including an unchanged collection.
The dashboard shows the age of the latest successful collection separately from verification.
A device can have a failed collection and a valid earlier snapshot.

Checks run after collection and in bounded background batches of up to 500 records, due after
10 minutes, with a 15-second pause between batches. Each check reads the exact file, authenticates
encrypted data, checks for empty, binary or pager-ended output and matches its SHA-256 sidecar.
The result is evidence as of the displayed check time. **Missing** means the file could not be found,
**Invalid** includes mismatches and failed authentication, **No checksum** identifies unverified files,
and **Unknown** includes unavailable records and read failures. Results expire after 30 minutes.
A portal deletion invalidates the reference immediately. Changes outside VAULT are visible on recheck.
Earlier versions remain available for manual review. VAULT does not assume they match the latest collection.

These checks cannot prove completeness for every vendor or replace an isolated restore exercise.
Plan database and disk capacity for check traffic and the full selected log retention period.
The daily cleanup uses time only, preserving the latest successful entry per IP. If pruning removes
the previous side of a configuration change, the dashboard retains counts and attribution while
the newer version exists, and marks the diff unavailable.

### 3. Second pass inside the same job (infrastructure/backups/backup_jobs.py)
After the run, devices whose failure was `transient` or `auth` are tried **again in the same job**:
after a cool-down of `DBMS_RETRY_COOLDOWN` seconds (default 60), with at most `DBMS_RETRY_PASS_WORKERS`
(default 3) parallel sessions and 3 s between logins. A device that succeeds replaces its failed row
("succeeded on the automatic second try"). The job chip shows "Retrying N devices". Stop backup works
during the cool-down and the second pass. `DBMS_RETRY_PASS=0` turns the pass off.

### 4. Background retry queue (infrastructure/scheduling/services.py)
Every job, manual or automatic, ends by updating the queue (`pending_backup_device_ids` + `retry_info`):
- success → leaves the queue; permanent failure → leaves the queue (a person must act);
- `offline` → waits; pinged every `DBMS_RECONNECT_RETRY_SECONDS` (60 s); backed up when it answers;
  dropped after `DBMS_RETRY_MAX_DAYS` (7) days;
- `transient` → retried after 10 min, 30 min and 2 h, then dropped;
- `auth` → retried once after 15 min, then dropped;
- devices a crashed job never reached → retried like `offline`.
- a service shutdown/restart is recorded separately from **Stop backup**. Explicitly interrupted rows
  and devices not reached remain eligible for retry after restart. A deliberate operator Stop still
  suppresses recovery of work it cancelled. The shutdown marker survives a process crash.
- if a successful snapshot was published before the coordinator flushed job progress, recovery uses
  the device's atomically saved RecoveryPoint and successful log to avoid collecting that device again.
  Job creation and the scheduled-run marker commit together, preventing a crash just after dispatch from
  rescheduling the entire fleet.
The scheduler (every 30 s) pings only the devices that are due and starts one "retry-after-reconnect" job
for those that answer. The earliest per-device deadline sets `pending_retry_after`. The scheduler
reserves due probes under the queue lock before sending pings. An unrelated job can finish
during those probes without delaying the next check. New devices' first backups no longer wait behind this queue.

### 5. Backup on configuration change (System Settings switch)
`change_backup_tick` (infrastructure/scheduling/services.py, every 60 s) reads every device's `change` events from
the Session Log and starts one "config-change" job for the devices that are due. **Every change is backed up within
20 minutes.** The rule is `change_backups_due` in domain/scheduling/rules.py:

| Situation | Backed up | Constant |
|---|---|---|
| A save (save / write memory / commit) came after the last change | 2 minutes after the save | `CHANGE_SAVED_QUIET_S` |
| Nothing saved, a device that saves on its own, or one that does not report its saves | 10 minutes after the last change | `CHANGE_QUIET_S` |
| Changes still going on | 20 minutes after the first change not backed up yet | `CHANGE_DEADLINE_S` |
| The last change backup of the device failed | tried again 30 minutes later | `CHANGE_RETRY_S` |

Only real changes count: changes made after the switch was turned on, within the last 24 hours, and newer than
the device's last saved or unchanged backup. A save, the lines it writes itself and the answer to its prompt are
not changes (`classify_change` / `change_state` in domain/commandlog/syslog_parsers.py), so a `write memory` on its
own starts no backup. What counts as a save:
- Huawei / H3C: `save` (on VRP 8, `commit` only applies the change; `save` stores it). When the answer to
  "[Y/N]" comes as a record of its own, `Y` keeps the save and `N` cancels it;
- Cisco / BDCOM: `write`, `write memory`, `write all`, `copy running-config startup-config` (also as IOS expands it,
  `copy system:/running-config nvram:startup-config`); IOS sends these only through the Device Setup EEM applet.
  A "configuration finished" line right after a `do write` keeps it saved;
- Juniper: `commit` (not `commit check`, not `commit confirmed`, which Junos rolls back unless a later commit
  confirms it); the change-log lines written while the commit runs keep it saved;
- MikroTik, FortiGate: every change is saved on its own, so they wait the 10 quiet minutes.

The Session Log shows "Saved" / "Not saved" on a session with changes, by the same rule, only for devices that
reported a save in the last 30 days (a Cisco without the EEM applet never does). It waits while another job runs,
takes at most 50 devices per job, and only devices in Device Inventory. Turning the switch on or off is recorded
in the audit trail. The device must send its configuration changes in syslog (Device Setup, "Command logging");
a device that does not is still covered by the schedule.

### 6. Visible to the operator
Backup Jobs shows **Waiting to retry** (device, why, since when, attempts, next check), failure messages say
what VAULT will do next, and the job chip shows the second pass.

### 7. One alert per job (Telegram / email, optional)
When a job ends it sends at most ONE message (domain/backups/job_alert.py), listing: failures that need a person;
temporary failures only when the automatic retry failed too; devices that went offline in this job (not those
already offline before, so no repeat every night); and offline devices VAULT stopped waiting for after
`DBMS_RETRY_MAX_DAYS`. At most 40 devices are listed; the rest are counted. Hundreds of failures (AAA or uplink
down) therefore give one message, not hundreds.

## Settings (`/opt/vault/.env`, then `sudo systemctl restart vault`)
| Variable | Default | Meaning |
|---|---|---|
| `DBMS_COMMAND_IDLE_SECONDS` | 180 | give up when the device sends nothing for this long |
| `DBMS_COMMAND_TIMEOUT` | 3600 | longest time for one device's configuration (ceiling) |
| `DBMS_SSH_TIMEOUT` | 30 | SSH connect / login timeout (second try: double) |
| `DBMS_LOGIN_SPACING` | 0.5 | seconds between two new SSH logins (0 = off) |
| `DBMS_RETRY_PASS` | 1 | second pass inside the job (0 = off) |
| `DBMS_RETRY_COOLDOWN` | 60 | seconds before the second pass |
| `DBMS_RETRY_PASS_WORKERS` | 3 | parallel sessions in the second pass |
| `DBMS_RECONNECT_RETRY_SECONDS` | 60 | how often offline devices are pinged |
| `DBMS_RETRY_MAX_DAYS` | 7 | how long an offline device is waited for |
| `DBMS_AUTH_REJECT_LIMIT` | 3 | rejected logins per username in one job before it is not used again |
| `DBMS_SHRINK_GUARD_PERCENT` | 50 | refuse a configuration smaller than this % of the last one (0 = off) |

## Verification
A simulated SSH device (paramiko server in the test suite) proves: a device that sends its configuration
slowly for longer than the old 300 s-style limit is saved; a device that goes silent fails after the idle
time with a clear message; a fast device is unaffected; the second pass and the queue rules work.
