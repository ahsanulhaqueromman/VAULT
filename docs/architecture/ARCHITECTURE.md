# Architecture

How the VAULT is put together. For "which file does what", see
[FILE_GUIDE.md](FILE_GUIDE.md); to add or change something, see [CONTRIBUTING.md](../../CONTRIBUTING.md).

## Components

![System architecture](diagrams/system-architecture.svg)

- **VAULT application** (one process, service `vault`): web pages, JSON API, the SSH backup engine, the
  scheduler and the ping monitor (background threads started by `config/background.py`).
- **Syslog receiver** (its own process): turns the devices' syslog into Session Log logins, commands and
  changes. It accepts only NAS Clients addresses, at most 200 messages a second per device.
- **FreeRADIUS** never talks to the app. Both use the `radius` database, so a user, level, device limit or new
  switch saved in the panel is used on the next login, with no restart.

### Databases

![Database schema](diagrams/database-er.svg)

- **`dbms`**: the application's own tables, created by Django migrations. The only foreign keys are
  `devices_device.created_by` → `accounts_user` and `commandlog_breakglasslogin.event_id` →
  `commandlog_commandevent`; everything else that belongs to a device is matched by its address.
- **`radius`**: FreeRADIUS's schema (`radcheck`, `radusergroup`, `radgroupreply`, `nas`, `radpostauth`,
  `radacct`; VAULT never migrates them, and radacct is used by FreeRADIUS only) and the VAULT tables `dbms_user_nas`, `dbms_user_grant`,
  `dbms_nas_role` and `radius_auditlog`. `infrastructure/radius/repositories.py` (`RadiusRouter`) sends these
  models to this database and keeps every other table out of it.

## Clean Architecture (server)

The code is split into four layers, one top-level folder each, with one folder per app inside every layer
(`accounts`, `audit`, `devices`, `backups`, `scheduling`, `monitoring`, `snmp`, `racks`, `radius`, `commandlog`). Dependencies point
**inwards only**: an outer layer may use an inner one, never the other way round.

```
presentation/<app>/  ──>  config/container.py  ──>  application/<app>/  ──>  domain/<app>/
   HTTP, pages            composition root           use cases                 rules, entities, ports
                                │                                                   ▲
                                └──────────────>  infrastructure/<app>/  ───────────┘
                                                  Django models, SQL, SSH, files, OS
```

| Layer | Folder | What lives there | May use |
|---|---|---|---|
| Domain | `domain/<app>/` | Entities, rules, ports (interfaces). Pure Python: secret masking, the custom-command allow-list, vendor list, syslog parsers, RADIUS session matching | the standard library and `domain/` only |
| Application | `application/<app>/` | Use cases (add a device, sign in, lock a user ...) working through the ports | `domain/` and `application/` only |
| Infrastructure | `infrastructure/<app>/` | Django apps (`models.py`, `migrations/`, `apps.py`, `admin.py`), queries (`selectors.py`, `queries.py`), stores (`repositories.py`), services that do I/O (`services.py`, `backup_jobs.py`, `syslog_receiver.py`), SSH (`ssh_client.py`) | everything except `presentation/` |
| Presentation | `presentation/<app>/` | `views.py`, `urls.py`, `serializers.py`. Receives the request, sends the answer; passwords never leave the server | `domain/`, `core/`, and the rest only through `config/container.py` |

`config/container.py` is the only place that names an adapter: it builds every feature's use cases
(`devices()`, `accounts()`, `audit()`, `backups()`, `radius()`, `scheduling()`, `session_log()`, `monitoring()`, `snmp()`, `racks()`)
with their Django / Fernet / SSH / SNMPv2c / FreeRADIUS adapters. Tests build the use cases with in-memory fakes
instead (`tests/unit/devices/fakes.py`, and the fakes at the top of each `tests/unit/<app>/` test).

**Where each app stands.** Every app has its pure rules in `domain/<app>/` (`rules.py`, plus
`secret_masking.py`, `folder_ownership.py`, `job_summary.py`, `syslog_parsers.py`, `radius_events.py`,
`sessions.py` ...), its ports in `domain/<app>/ports.py` and its use cases in `application/<app>/`; views only
read the request, record who did what and answer. `backups`, `commandlog`, `radius`, `scheduling` and
`monitoring` are mostly Django, SSH, FreeRADIUS SQL and OS work, so their adapters in `infrastructure/<app>/`
are larger (selectors.py, services.py, backup_jobs.py ...) and implement the ports directly. New rules go
to `domain/` first.

The Django app labels did not change when the code moved (`backups`, `radius`, ...), so the table names and
the migration history are the same.

### Example: Backup now, file by file

![Backup now: one request through the layers](diagrams/backup-now-flow.svg)

| Step | Layer | File | What happens |
|---|---|---|---|
| 1 | Presentation | `presentation/backups/views.py` | `start_backup()` accepts `POST /api/backup` from an Operator or Administrator; `record_audit()` (`presentation/shared/audit.py`) records who pressed it and from where |
| 2 | Application | `application/backups/use_cases.py` (via `config/container.py`) | `BackupUseCases.start()` cleans the selected ids with `domain/backups/rules.py` `device_ids()` |
| 3 | Infrastructure | `infrastructure/backups/services.py` | `start_manual_backup()` picks the devices, creates the `BackupJob` and starts it in a background thread; the page gets the job id at once |
| 4 | Infrastructure | `infrastructure/backups/backup_jobs.py` | `run_job()` pings every device first, then runs up to 200 SSH sessions at once and gives failed devices a second try |
| 5 | Infrastructure | `infrastructure/backups/services.py` | `backup_device()` compares the new configuration with the last version: unchanged, changed, or much smaller (`domain/backups/config_guard.py`: not saved) |
| 6 | Infrastructure | `infrastructure/backups/ssh_client.py` | `fetch_config()` logs in over SSH (host key pinned) and runs the read-only command from `domain/devices/vendors.py` |
| 7 | Infrastructure | `infrastructure/backups/repositories.py` | `stage_backup()` writes the file under `data/backups/`; `commit_result()` records `BackupLog` and the device status and publishes the file in one transaction, then the SHA-256 checksum and a `ConfigChange` to review |
| 8 | Presentation | `presentation/backups/views.py` | `job_status()` gives the page the job's progress until it finishes |

Later, when a non-administrator opens the saved file, `domain/backups/secret_masking.py` hides passwords, keys and
SNMP communities.

| App | presentation: views.py | domain | infrastructure |
|---|---|---|---|
| `accounts` | sign-in pages, `/api/me`, `/api/users` | password rules, lockout (`rules.py`), ports | users, sign-in history, Django sessions (`adapters.py`, `queries.py`) |
| `audit` | `presentation/shared/audit.py` (`record_audit()` for every view) | entry rules, sign-in actions (`rules.py`), the `AuditStore` port; use cases in `application/audit/` | the audit table (`repositories.py`) |
| `devices` | `/api/devices`, `/api/credentials` | validation, saved logins, vendors, custom-command policy | inventory, saved login profiles (`repositories.py`, `queries.py`) |
| `backups` | `/api/backup`, `/api/jobs`, `/api/logs`, `/api/backups` | secret masking, folder ownership | jobs, logs, versions, reports, alerts; `ssh_client.py`, `repositories.py`, `backup_jobs.py`, `change_reports.py`, `summary_report.py` |
| `monitoring` | `/api/ping`, `/api/dashboard` | | ping, background monitor, Dashboard numbers, server health |
| `snmp` | `/api/snmp/*` | ASN.1/BER codec (`codec.py`), MIB OIDs & PSU/CPU/IF-MIB parsers (`mib.py`), rules, ports | encrypted profiles, device SNMP config/status, live port cache, UDP 161 `client.py`, background `services.py` |
| `racks` | `/api/racks*` | sites, cabinets, U-slot mounting rules, capacity rules, ports | cabinet/asset models, repositories, PDF elevation report (`pdf_report.py`) |
| `scheduling` | `/api/settings` | | settings, the backup timer, retry queue, next run |
| `radius` | `/api/radius/*` | | RADIUS users, levels, NAS, logins, limit violations, FreeRADIUS restart; `repositories.py` (second database) |
| `commandlog` | `/api/radius/commands*` | syslog parsers, RADIUS login / logout matching | sessions, devices sending logs, receiver state; `syslog_receiver.py` (UDP and TCP 514) |
| `core` | pages, `/healthz`, `api.py`, `middleware.py` | | `exceptions.py`, `netguard.py`; persistence: `crypto.py`, `keys.py` |

**Between apps**: a use case gets other features through ports or their use cases, wired in
`config/container.py`. The Dashboard (`application/monitoring/use_cases.py`) reads devices through
`DeviceDirectory`, backup numbers through `BackupStats`, and uses the Scheduling and Session Log use cases;
presentation never touches `BackupLog.objects`. `core/` is
the shared kernel every layer outside `domain/` and `application/` may use; it uses only `domain/` and Django,
never a feature's application, infrastructure or presentation code, nor `config/`. `config/background.py`
starts the periodic services. Infrastructure never imports `config/` (no adapter fetches parts from the
container), and presentation never imports `django.db`: the container wraps the RADIUS reads and services so a
database that is down raises `domain.shared.errors.Unavailable` (HTTP 503) and lazy queries run before the data
leaves infrastructure (`infrastructure/shared/guarded.py`). Maintenance commands (`core/management/commands/`) may use
any app's models directly, like migrations.

**The rules are checked by a command**, so they cannot drift:

```bash
python manage.py check_architecture   # "Architecture OK" or the file, line and rule broken
```

The rules themselves are in `core/architecture.py`; run the check before every release.

## Pages: one URL per screen

Every screen is its own page. The list lives in one place, **`core/pages.py`**:

| Key | URL | Template | Role |
|---|---|---|---|
| `dashboard` | `/dashboard` | `dashboard/index.html` | Viewer |
| `devices` | `/devices` | `devices/index.html` | Viewer |
| `device` | `/devices/<id>` | `devices/detail.html` | Viewer |
| `backups` | `/backups` | `backups/index.html` | Viewer |
| `reports` | `/reports` | `reports/index.html` | Viewer |
| `racks` | `/racks` | `racks/index.html` | Viewer |
| `racks-sites` | `/racks/sites` | `racks/sites.html` | Viewer |
| `racks-equipment` | `/racks/equipment` | `racks/equipment.html` | Viewer |
| `racks-capacity` | `/racks/capacity` | `racks/capacity.html` | Viewer |
| `jobs` | `/jobs` | `jobs/index.html` | Viewer |
| `logs` | `/logs` | `logs/index.html` | Viewer |
| `radius-users` | `/radius/users` | `radius/users.html` | Administrator |
| `radius-nas` | `/radius/nas` | `radius/nas.html` | Administrator |
| `radius-audit` | `/radius/audit` | `radius/audit.html` | Administrator |
| `radius-commands` | `/radius/commands` | `radius/commands.html` (Session Log) | Administrator |
| `radius-setup` | `/radius/setup` | `radius/setup.html` (Device Setup) | Administrator |
| `users` | `/users` | `accounts/users.html` | Administrator |
| `settings` | `/settings` | `settings/index.html` | Administrator |

The registry drives the URL table (`config/urls.py`), the side menu, the breadcrumb, the browser-tab title and
access. A role below the page's role gets `presentation/templates/errors/forbidden.html` (HTTP 403). `/` opens the Dashboard;
after signing in the user returns to the page they asked for (`/login?next=/devices`).

### Request flow of a page

1. `core/views.py: page_view()` looks the key up in the registry and renders the page's template.
2. Every page template does `{% extends "base.html" %}` and fills `{% block content %}`.
3. `presentation/templates/base.html` draws the side menu (for this role), top bar, shared pop-ups, and sets
   `<body data-page="devices" class="r-admin">`.
4. The browser loads the scripts (below); `core/start.js` calls the page's loader, which fetches its data
   from the JSON API and draws it.

## Browser code

All scripts load on every page, in a fixed order, and share one global scope: one cached set, no build step,
and a function from an earlier file can be used directly.

```
presentation/static/js/core/    shared by every page
  transition.js     smooth page transitions
  early.js          side-menu state before the page is drawn
  helpers.js        $, $o, esc, toast, api(), dates, confirm pop-up, pager, PAGE / showTab / openDevice
  menu.js           menu button (minimise on a computer, drawer on a phone), RADIUS drop-down, account menu
  account.js        signed-in user (ME), sign out, change own password
  alarm.js          hardware-alarm loop & mute controls
  notifications.js  top-bar notification bell & badge
  backup-jobs.js    start / follow / stop a backup (top-bar chip on every page)
  search.js         global search (Ctrl+K)
  start.js          PAGE_INIT: runs the open page's loader; idle sign-out
  responsive.js     tables become cards on phones
presentation/static/js/pages/   screen & module scripts (dashboard, devices, racks, backups, snmp, reports, jobs, logs, users, settings, radius, commands)
presentation/static/js/pages/auth.js   sign-in page only
```

Rules that keep this safe:

- **Only the open screen loads data.** `PAGE` (from `body[data-page]`) selects the loader in `PAGE_INIT`.
- **Page bindings never break other pages.** A page script binds its buttons with `$o("#id")`, which returns a
  detached placeholder when the element is not on this page. Code that runs on a timer checks `PAGE`.
- **Live updates in place.** `morph(el, html)` changes only what differs, so tables and charts do not flicker.
- **Navigation is plain links.** `showTab("devices")` and `openDevice(id)` change `location`; links saved from the
  old one-page version (`/#devices`, `/#device/12`) are redirected by `start.js`.

Styles: `presentation/static/css/app.css` for the application (sections: tokens, base, shell, components, pages, motion,
responsive) and `presentation/static/css/auth.css` for the sign-in page.

## Backups

`infrastructure/backups/backup_jobs.py` runs one job at a time: ping every device in parallel, then up to N SSH sessions
(Settings → Performance). For each device `infrastructure/backups/services.py`:

1. reads the configuration over SSH (`ssh_client.py`, vendor command from `domain/devices/vendors.py`)
2. compares it with the latest saved version, ignoring lines that change on every read (clock, timestamps)
3. unchanged → records the check only; changed → writes a hidden `.part` file, then renames it **inside the same
   database transaction** that records the result (`infrastructure/backups/repositories.py`), then writes a SHA-256 checksum

A failure or Stop at any point leaves no partial file and does not change the last good backup.

Slow devices, login bursts and offline devices are handled as described in
[BACKUP_RELIABILITY.md](BACKUP_RELIABILITY.md): VAULT waits while a device sends data and gives up only when it
goes silent; logins are paced; temporary failures get an automatic second try in the same job; offline and
still-failing devices wait in a retry queue. A device's failure is written to the database only when final.

## RADIUS / AAA

The panel writes the standard FreeRADIUS tables (`radcheck`, `radusergroup`, `radgroupreply`, `nas`) and one
extra table, `dbms_user_nas` (where a user may log in). FreeRADIUS uses three policies from `deploy/radius/`:

- `dbms_dynamic_clients`: a switch added on NAS Clients works without a restart
- `dbms_device_limit`: refuses a login on a device outside the user's list
- `dbms_huawei_levels`: caps the level at 3 on "Huawei (levels 0-3 only)" switches

Access levels send each vendor's attribute with `:=`, so nothing else can override the level chosen in the
panel. `deploy/radius/check_levels.sh` verifies the whole chain on a server.

- **Passwords** are never stored in clear text (`services.password_rows`): SHA-512-crypt
  (`Crypt-Password`, `core/sha512crypt.py`) answers PAP logins, and the NT hash (`NT-Password`, `core/nthash.py`) answers
  MS-CHAP / MS-CHAPv2, which MikroTik RouterOS uses for management logins. Both are written every time a
  password is set; a user saved before SHA-512-crypt keeps the older `SSHA2-256-Password` until the password
  is set again (`check_levels.sh` counts them).
- **Deactivated users** (`POST /api/radius/users/<name>/active` with `{"active": false}`): one radcheck row
  `Auth-Type := Reject` (`services.set_user_active`), so FreeRADIUS refuses every PAP and MS-CHAP login; password,
  level and devices stay, and a password change keeps the row. Activating deletes it. Users warns when
  `radpostauth` shows an Access-Accept for a user after it was deactivated (`selectors.disabled_but_accepted`).
- **BlastRADIUS** (CVE-2024-3596): `deploy/radius/enable_blastradius.sh` (run by the installer) makes sure
  radiusd.conf has `require_message_authenticator = auto` and `limit_proxy_state = auto`.
- **Firewall**: UDP 1812 / 1813 and 514 open only for NAS Clients addresses (`deploy/radius/vault-radius-firewall`,
  run after every NAS change).
- **NAS names**: an entry added without a name gets the host name the device sends in its syslog
  (`services.name_nas_from_syslog`, called by the receiver); a typed name is never changed.

## Session Log

```
 device ──syslog──> syslog_receiver.py ──syslog_parsers.py──> CommandEvent (dbms)     logins, commands, changes
                         │                       SyslogSource            per sender: counts, host name
                         └─ heartbeat ────────> ReceiverState           running, ignored / dropped counts
 FreeRADIUS ──────────────────────────────────> radpostauth / radacct   RADIUS logins and logouts
                                                        │
 selectors.sessions(): events + RADIUS logins / logouts ┘──> one card per login (login → commands → logout)
```

- A session is built on each request from the period asked for (plus 24 hours before it, for a session already
  going), at most 20,000 events; with no logout it shows as active for 5 minutes after the last event.
- Device names: NAS Clients, then Device Inventory, then the syslog host name (`selectors._namer`).
- The warnings on the page (receiver not installed or not running, messages ignored or dropped) carry the
  steps to fix them; ignored / dropped can be cleared (`POST /api/radius/commands/notes/<note>/dismiss`).
- Cisco IOS logs configuration commands only (archive log); show / ping come from the event manager applet in
  Device Setup. The part after a pipe is never sent by Cisco.
- Authentication Audit's **From** falls back to the Session Log (`selectors.fill_login_sources`) when the
  device sends no Calling-Station-Id.

## SNMPv2c Telemetry

- Pure-Python BER/ASN.1 read-only SNMPv2c (`domain/snmp/codec.py`) sends only `GetRequest`, `GetNextRequest`, and `GetBulkRequest` over UDP 161 (`infrastructure/snmp/client.py`); `SET` is never implemented. Target IP addresses are resolved and checked against `DBMS_ALLOWED_NETWORKS` (`core/netguard.py`).
- Multi-vendor MIB parsers (`domain/snmp/mib.py`) collect Power Supplies (total / ON / DOWN counts + per-PSU details), CPU utilization %, physical port counts (`ifType` physical interfaces Up/Down), live IF-MIB tables, and `sysUpTime` to detect unexpected reboots.
- Reusable Fernet-encrypted community profiles (`SnmpProfile`, with one optional Default) and per-device state (`DeviceSnmp`) sit in `infrastructure/snmp/models.py`; plain-text communities are never returned to browsers.
- `application/snmp/use_cases.py` drives background polling, short-lived live IF-MIB port caching, **Needs attention** health/reboot alerts (`application/monitoring/use_cases.py`), and one-click **Sync → Rack** updates.

## Rack Diagram (DCIM)

- `domain/racks/`, `application/racks/`, `infrastructure/racks/`, and `presentation/racks/` manage Sites, Cabinets, U-slot front/rear Rack Elevation items, Space & Power capacity rules, and print-ready PDF exports (`infrastructure/racks/pdf_report.py`).
- Each mounted rack device links directly to Device Inventory and reflects live SNMP PSU/CPU/port status as well as **Sync → Rack** hardware fields (`model_name`, `serial_number`, `port_count`).

## Security

- Every JSON endpoint goes through `core/api.py` (`@api(GET="viewer", POST="operator", ...)`): method and
  role are checked on the server, never only in the browser.
- Device passwords are encrypted with Fernet (`data/secret.key`); they reach the browser only when an
  administrator presses Show, which is audited.
- Strict Content-Security-Policy (no inline or eval scripts), HSTS on HTTPS, no search-engine indexing,
  generic error messages (`core/middleware.py`).
- Sign-in lockout after 4 failures from one IP, 5 for one IP and account, or 15 for one account across IPs; idle sign-out and sign-in history with the real client IP.
