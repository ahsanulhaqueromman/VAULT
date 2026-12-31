<a id="top"></a>

<div align="center">

<img src="presentation/static/img/bdren-logo.png" alt="BdREN VAULT logo - open-source network configuration backup and monitoring" width="96">

# BdREN VAULT

### Open-source network configuration backup, SNMP monitoring, DCIM rack diagrams and RADIUS / AAA in one self-hosted portal

*Backup Today… Ensure Tomorrow…*

<p>
<b>BdREN VAULT</b> is a free, self-hosted <b>network automation</b> and <b>network configuration management (NCM)</b>
platform built with <b>Python, Django and PostgreSQL</b>. It backs up running configurations of
<b>Cisco, Huawei, Juniper, MikroTik, Fortinet, Arista, HPE, BDCOM, V-SOL and TP-Link</b> switches, routers,
firewalls and OLTs over SSH, shows config diffs, monitors hardware with <b>SNMP</b>, draws <b>DCIM rack elevations</b>
and controls device logins with <b>FreeRADIUS AAA</b>.
</p>

[![Tests](https://github.com/ahsanulhaqueromman/VAULT/actions/workflows/browser-smoke.yml/badge.svg?branch=main)](https://github.com/ahsanulhaqueromman/VAULT/actions/workflows/browser-smoke.yml)
[![Security](https://github.com/ahsanulhaqueromman/VAULT/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/ahsanulhaqueromman/VAULT/actions/workflows/security.yml)
[![Clean Architecture](https://img.shields.io/badge/architecture-clean%20%C2%B7%20checked%20in%20CI-0f766e?style=flat-square)](docs/architecture/ARCHITECTURE.md)
[![Security review](https://img.shields.io/badge/security%20review-0%20critical%20%C2%B7%200%20high-0f766e?style=flat-square)](docs/security/AUDIT_REPORT.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-16a34a?style=flat-square)](LICENSE)

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#requirements)
[![Django](https://img.shields.io/badge/Django-5.2%20LTS-092E20?style=flat-square&logo=django&logoColor=white)](#technology-stack)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-14%2B-4169E1?style=flat-square&logo=postgresql&logoColor=white)](#requirements)
[![FreeRADIUS](https://img.shields.io/badge/FreeRADIUS-3.x-D22128?style=flat-square)](#radius--aaa)
[![nginx](https://img.shields.io/badge/nginx-HTTPS-009639?style=flat-square&logo=nginx&logoColor=white)](#ports-and-services)
[![Netmiko](https://img.shields.io/badge/Netmiko-read--only%20SSH-334155?style=flat-square)](#configuration-backup)
[![SNMPv2c](https://img.shields.io/badge/SNMPv2c-read--only%20UDP%20161-0284c7?style=flat-square)](#snmpv2c-hardware--port-monitoring)
[![Ubuntu / Debian](https://img.shields.io/badge/Ubuntu%20%2F%20Debian-22.04%2B%20%2F%2012%2B-E95420?style=flat-square&logo=ubuntu&logoColor=white)](#requirements)

**[Overview](#overview)** &nbsp;·&nbsp;
**[Screenshots](#screenshots)** &nbsp;·&nbsp;
**[Features](#features)** &nbsp;·&nbsp;
**[Architecture](#architecture)** &nbsp;·&nbsp;
**[Security](#security)** &nbsp;·&nbsp;
**[Installation](#installation)** &nbsp;·&nbsp;
**[Operations](#operations)** &nbsp;·&nbsp;
**[Docs](#documentation)**

<br>

<a href="docs/screenshots/dashboard.png"><img src="docs/screenshots/dashboard.png" alt="BdREN VAULT dashboard showing network device backup status, SNMP power supply and CPU health, and alarms" width="900"></a>

</div>

<br>

<table>
<tr>
<td width="33%" valign="top">

#### 💾 Configuration backup
Scheduled and on-demand SSH backups of switches, routers, firewalls and OLTs. Every version kept, every change shown line by line.

</td>
<td width="33%" valign="top">

#### 📡 SNMPv2c health &amp; ports
Live Power Supply (PSU ON/DOWN), CPU utilization, and physical port Up/Down monitoring with on-demand IF-MIB port tables.

</td>
<td width="33%" valign="top">

#### 🗄️ Rack Diagram (DCIM)
Interactive front/rear cabinet elevation, U-slot mounting, space &amp; power capacity planning, PDF export, and one-click SNMP sync.

</td>
</tr>
<tr>
<td valign="top">

#### 🔐 RADIUS / AAA
Who may log in to which device, at which level. FreeRADIUS answers every login, even while the portal restarts.

</td>
<td valign="top">

#### 📜 Session Log
Every device login as a session: who, from where, every command and configuration change, until logout.

</td>
<td valign="top">

#### 🚨 Alarms and alerts
SNMP PSU Down, High CPU &amp; unexpected reboots, syslog hardware alarms, changes to review, break-glass logins, failed backups.

</td>
</tr>
<tr>
<td valign="top">

#### 🔎 Config search
Find any text across the saved configuration of every device, with secrets masked for non-administrators.

</td>
<td valign="top">

#### 🎨 Responsive Light &amp; Dark UI
Desktop, tablet and phone layouts in a cohesive enterprise console with instant Light/Dark themes and zero external CDNs.

</td>
<td valign="top">

#### 🛡️ Read-only by design
VAULT only reads device state. SSH backups use read-only allow-lists and SNMPv2c only uses GET/GETNEXT/GETBULK (never SET).

</td>
</tr>
</table>

### Quick start

```bash
git clone https://github.com/ahsanulhaqueromman/VAULT.git BdREN-VAULT
cd BdREN-VAULT
sudo bash deploy/install.sh        # then open https://<server-address>/
```

Full steps in [Installation](#installation) · tested with **20,000+ devices** and **30,000+ RADIUS users / NAS clients**.

<details>
<summary><b>Contents</b></summary>

<br>

| Product | Design | Deployment | Operations | Reference |
|---|---|---|---|---|
| [Overview](#overview) | [Architecture](#architecture) | [Requirements](#requirements) | [Operations](#operations) | [Project structure](#project-structure) |
| [Screenshots](#screenshots) | [Technology stack](#technology-stack) | [Ports and services](#ports-and-services) | [Data and retention](#data-and-retention) | [Documentation](#documentation) |
| [Features](#features) | [Security](#security) | [Installation](#installation) | | [License](#license) |
| [Pages in the portal](#pages-in-the-portal) | | [Configuration](#configuration) | | [Author](#author) |
| [Roles](#roles) | | [Updating](#updating) | | |

</details>

---

## Overview

BdREN VAULT gives a network team one place for four connected workflows:

| | |
|---|---|
| **Configuration backup** | Connects to switches, routers, firewalls and OLTs over SSH, saves the running configuration on a schedule or on demand, keeps every version and shows exactly what changed. |
| **SNMPv2c hardware &amp; port monitoring** | Polls read-only SNMPv2c for Power Supply status (ON/DOWN), CPU utilization %, physical ports Up/Down, unexpected reboots, and on-demand live IF-MIB interface tables. |
| **Rack Diagram (DCIM)** | Tracks Sites, Cabinets, U-slot Rack Elevation (front/rear), mounted asset inventory, Space &amp; Power budgets, elevation PDFs, and SNMP hardware sync. |
| **RADIUS / AAA access control** | Decides who may log in to those devices, at which access level and on which devices. FreeRADIUS answers every device login against these rules. |

The web application **manages** the data; **FreeRADIUS** answers device logins on its own, so logins keep
working while the web application restarts or is updated.

> [!NOTE]
> VAULT only **reads** device configuration (read-only SSH) and telemetry (`GET`/`GETNEXT`/`GETBULK` SNMPv2c, never `SET`). It never sends a command or packet that modifies a device.

Tested with **20,000+ devices** and **30,000+ RADIUS users / NAS clients** on generated data.

### Supported devices

| Vendor | Platforms (SSH config backup) |
|---|---|
| **Cisco** | IOS / IOS-XE, NX-OS (Nexus), ASA |
| **Huawei** | VRP (S / AR / CloudEngine), SmartAX OLT (MA56xx / MA58xx) |
| **Juniper** | Junos |
| **MikroTik** | RouterOS |
| **Fortinet** | FortiOS (FortiGate) |
| **Arista** | EOS |
| **HPE** | Comware |
| **BDCOM** | Switch / OLT |
| **V-SOL** | OLT / Switch |
| **TP-Link** | Omada / JetStream switches |
| **Other** | Any device with a CLI over SSH (generic driver) |

SNMPv2c monitoring (power supplies, CPU, ports) uses the standard IF-MIB and HOST-RESOURCES-MIB plus vendor MIBs
for Cisco, Huawei, Juniper, MikroTik, Fortinet, BDCOM, HPE, TP-Link and Dell Networking. See [Features](#snmpv2c-hardware--port-monitoring).

---

## Screenshots

<table>
<tr>
<td width="50%"><b>Configuration Backups</b> · comparing two versions<br><br><a href="docs/screenshots/configuration-backups.png"><img src="docs/screenshots/configuration-backups.png" alt="Network configuration backup diff comparing two versions of a router configuration"></a></td>
<td width="50%"><b>Session Log</b> · each login with its commands<br><br><a href="docs/screenshots/session-log.png"><img src="docs/screenshots/session-log.png" alt="Session Log of device logins and executed commands from FreeRADIUS accounting and syslog"></a></td>
</tr>
<tr>
<td><b>RADIUS Users</b> · access levels and devices<br><br><a href="docs/screenshots/radius-users.png"><img src="docs/screenshots/radius-users.png" alt="RADIUS users with access levels and allowed network devices"></a></td>
<td><b>Dashboard</b> · the network at a glance<br><br><a href="docs/screenshots/dashboard.png"><img src="docs/screenshots/dashboard.png" alt="Network monitoring dashboard"></a></td>
</tr>
</table>

<sub>Taken on a test installation with made-up devices, users and documentation-range addresses (RFC 5737).
Re-take them with <a href="docs/screenshots/capture.py">docs/screenshots/capture.py</a>.</sub>

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## Features

### Configuration backup
- Scheduled backups (selected days of the month, daily, every N days or every N minutes) and on-demand
  backups of one device, a selection or the whole inventory
- **Device Inventory** starts a backup on every successful Add, Import or Edit save. If another job is running,
  repeated edits queue one backup using the latest settings. This works independently of syslog.
  For a replacement at the same address, select **Hardware replaced at the same IP** to clear stale SNMP readings
  and the previous backup status. Existing backup files and SSH host keys are retained. If the host key changes,
  follow the [independent verification and rotation procedure](docs/operations/SSH_TRUST.md) before retrying.
- **Backup on configuration change** (System Settings switch, off by default): when a device's syslog shows a
  configuration change, VAULT backs that device up once the engineer has been quiet for 10 minutes, so the saved
  copy matches the device. One job at a time, at most 50 devices per job, and a failed device waits 30 minutes
  before the next try
- A new version is saved only when the configuration actually changed; every version is kept with a
  SHA-256 checksum
- Line-by-line comparison of any two versions, and **Change Reports** for a period (CSV / PDF)
- **[Device operations](docs/operations/DEVICE_TOOLS.md)** includes personal dashboard pins, timed maintenance,
  a searchable SNMP port directory, chassis replacement alerts with automatic backup, and checksum verification
  for saved versions.
- **Config search** (Configuration Backups page, operators and administrators): finds text in the saved
  configurations of every device: the newest configuration when it has the text, otherwise the newest older
  version that has it (marked "Older version"), words on one line in any order or a "quoted phrase", and shows the
  matching lines with their line numbers. Operators search the masked text, so a secret cannot be found by
  guessing it. Every search is in the audit trail
- Patient SSH with an automatic retry queue for devices that were offline or slow
- Up to 200 parallel SSH sessions (`DBMS_MAX_WORKERS`, default 50)
- **Retention:** one setting keeps every log (Activity Logs, saved configurations, Session Log, accepted
  logins) for Forever, 12, 24 or 48 months. The newest configuration of every device is always kept.
  Rejected RADIUS logins expire after 24 hours. Activity Logs follow the selected period regardless of volume.

### Configuration secrets
- Signed-in Viewer, Operator and Administrator accounts can view original saved configuration files, including
  sensitive values. Assign portal access only to trusted staff. Viewers cannot use configuration download
  endpoints. Operators retain masked exports, comparisons, change reports and Config search; administrators
  retain full exports. RADIUS account management permissions are unchanged.
- New configuration snapshots (including staging files) are authenticated-encrypted on disk with a
  derived snapshot key. Preserve `secret.key` and any `secret.key.old` as recovery keys. Legacy
  snapshots remain readable and are **not automatically rewritten**. The portal decrypts files for
  authorized views, reports and exports. Exported configurations are plaintext; secure them separately.
  This protects isolated backup files, not a compromised running host that can access its key.
  Do not roll back to an older release that cannot read encrypted snapshots without first securing
  a recoverable copy of the new data.

**Supported platforms**

| Vendor | Platforms |
|---|---|
| Cisco | IOS / IOS-XE, NX-OS, ASA |
| Huawei | VRP, SmartAX OLTs |
| Juniper | Junos |
| MikroTik | RouterOS |
| Fortinet | FortiOS |
| Arista · HPE · TP-Link | EOS · Comware · Omada / JetStream |
| BDCOM · V-SOL | Switches and OLTs |
| Anything else | Generic SSH |

### SNMPv2c hardware & port monitoring
- **Pure-Python read-only SNMPv2c** (`domain/snmp/codec.py`, UDP 161): implements BER/ASN.1 `GetRequest`, `GetNextRequest`, and `GetBulkRequest` in the standard library with zero third-party SNMP libraries and **never sends SNMP `SET`**
- **Focused hardware & port telemetry:**
  - **Power supplies and slots** count only explicit health readings. Cards also show intermediate states such as `READY`, `SYNCING` and `SLEEP`. `PRESENT` confirms inventory only. An IOS XR processor missing from the CPU table can show `UNKNOWN`. A standby role alone cannot establish health.
  - **Vendor coverage** depends on the model, firmware and SNMP view. V-SOL and Arista use standard IF-MIB, HOST-RESOURCES-MIB, ENTITY-MIB, ENTITY-STATE-MIB and ENTITY-SENSOR-MIB where available. Dell Networking devices under enterprise 6027 can also report CPU and PSU state through DELL-NETWORKING-CHASSIS-MIB. These mappings apply to SNMP monitoring only.
  - **CPU Utilization:** multi-vendor MIB support (Cisco IOS/IOS-XE/NX-OS, Huawei VRP, Juniper Junos, MikroTik RouterOS, HOST-RESOURCES-MIB) with utilization gauge and configurable **High CPU** alert threshold (default `80%`)
  - **Physical ports** show **Up / Down / Other** totals. Open **Hardware & Ports** on a device to filter the live IF-MIB table by status, inspect link speed and optical TX/RX power. Filters and paging use the same cached reading; click **Refresh live** to obtain a new reading. Counter, VLAN membership and LLDP/CDP neighbor tables are not polled for this view.
  - **Partial readings** leave missing CPU and temperature values blank and keep existing alerts open until a new reading confirms recovery. A failed poll retains the last known snapshot. Incomplete live interface tables cannot overwrite the saved port directory.
  - **Other** includes administrative shutdown, unknown or missing operational status, testing, dormant and not-present interfaces. Run a fresh inventory poll after migrating to refresh saved port counts.
  - **Unexpected Reboot Detection:** compares `sysUpTime` across polls and raises an acknowledgeable alert in Dashboard **Needs attention** and Notification Bell if uptime drops
- **Reusable encrypted credential profiles:** administrators create one or more Fernet-encrypted SNMPv2c read-only community profiles in **System Settings** (marking one as **Default** so all switches/routers with the same read-only community work immediately without per-device configuration), with optional per-device override in Device Edit / Configure. Communities are never returned to the browser or written to logs
- **Device Detail top-level tabs:** `/devices/<id>` is organized into clean top-level tabs — **Configuration Backups** (with a compact single-line SNMP health glance strip linking straight to `#snmp`) and **Hardware & Ports** — plus one-click **Sync → Rack** and copy-ready Cisco, Huawei, Juniper, and MikroTik SNMPv2c CLI snippets (no ACL or optional `VAULT-SNMP-ACL`) on **Device Setup**

### Rack Diagram (DCIM)
- **Rack Elevation:** interactive cabinet view (19"/23" U-slots, front and rear mounting, drag/move placement, vendor icons, hover HUD/inspector, and live SNMP PSU/CPU/port health overlays)
- **Sites & Cabinets:** manage data center locations, rooms/rows, rack height (U), and cabinet power capacity
- **Mounted Assets & Sync:** track servers, switches, routers, firewalls, patch panels, UPS/PDUs, and copy SNMP-discovered `model_name`, `serial_number`, and `port_count` directly onto mounted rack items via **Sync → Rack**
- **Space & Power + PDF Export:** monitor available rack U space and power utilization across cabinets, and export print-ready rack elevation PDFs (`/api/racks/<id>/elevation.pdf`)

### RADIUS / AAA
- Device login accounts with three access levels: **super-admin**, **read-write**, **read-only**, mapped
  per vendor (Cisco privilege, Huawei level, Juniper class, MikroTik group, Fortinet profile)
- Limit a user to specific devices or to a device type. New devices of that type are covered automatically.
  New users start with no device access. Select **All devices** explicitly for unrestricted login.
- **Deactivate / Activate** a user from its Action menu: a deactivated user cannot log in to any device (a
  `Auth-Type := Reject` row in `radcheck`), keeps its password, level and devices, and is shown faded with a
  **Deactivated** badge; both are audited. If FreeRADIUS still accepts a deactivated user, Users shows a warning
- New NAS devices work immediately, with no FreeRADIUS restart
- A NAS device added without a name gets the name it sends in its syslog (for example Cisco
  `logging origin-id hostname`); the name is kept on NAS Clients and every page reads it from there
- User passwords need at least 8 characters and are never stored in clear text (SHA-512-crypt for PAP,
  NT hash for MikroTik MS-CHAPv2)
- NAS shared secrets: generated (24 random characters) or typed (at least 12 characters)
- **Authentication Audit:** every login attempt, with the device it went to and the address it came from
- **Session Log:** every device login as a session (who, which device, from where, how long) and,
  by device or by user, each session from login through every command and configuration change to logout; read from the devices' own
  syslog (Huawei, Cisco, Juniper, MikroTik, Fortinet) and the RADIUS logins; search, filter and export to CSV.
  Select **All retained history** to browse older sessions. **By Device** and **By User** show totals for
  the selected period and filters. Expand a group to see its separate login sessions. Each session opens
  one chronological log. **Load more** and **Load earlier** add up to 100 lines at a time to that log.
  Use **Refresh** for new activity. On **Sessions**, use **All commands** or a command filter to find
  sessions with matching activity. The log highlights matches and keeps surrounding lines for context.
  **Command history** scopes the results to one account and router. Remove either filter to widen the search.
  CSV and PDF export the matching commands when a command filter is selected.
  If multiple source IPs are active for one account on a router and a command has no source IP, use
  **Multiple possible sources** to find commands that could not be tied to a particular login.
  A session can include earlier activity for context. A command's result comes from
  the device. Missing results remain unknown, and a configuration command alone does not prove a change
  succeeded. Filter for missing logins or logouts and sessions without commands to review possible gaps.
  VAULT can only show events that were received, recognised and retained.
  CSV streams all matching sessions or actions. Browser PDF supports 500 sessions and 20,000 events,
  or 2,000 rows in command history.
  Run migrations and keep the background worker running (`manage.py serve` includes it, or run
  `manage.py run_background` separately). It combines RADIUS and Syslog once per report and removes
  inactive reports after 15 minutes, with extra time for CSV downloads. Large periods take longer to prepare.
  Each warning on the page (receiver stopped, messages ignored or dropped) has a **What to do** button with the
  steps, and **Done, dismiss** where it can be cleared
- Copy-ready configuration commands per vendor on the **Device Setup** page

### Monitoring and operations
- Continuous ICMP reachability monitoring (fping for large inventories) with an uptime dashboard
- **Dashboard:** devices online and average ping time, 24-hour uptime, last backup result and last run,
  the automatic schedule, a **Needs attention** list (devices offline now and for how long, devices whose last
  backup failed with the error, SNMP **PSU Down**, **High CPU** and **Unexpected reboot** alerts linking directly
  to `/devices/<id>#snmp`, devices changed after their last backup with who changed them), **Backup age**
  (how old each device's last good backup is, oldest first), **Response time** (median, 95th percentile and the
  slowest devices of the last ping check), recent configuration changes, device logins of the last 24 hours (administrators), and
  system health (disk, database, backup storage, log retention, Session Log receiver)
- Backup Jobs page with live progress, Activity Logs and one audit trail of every administrative action (panel and RADIUS)
- Responsive interface for desktop, tablet and phone across all screens (including Device Detail tabs, SNMP telemetry cards and port tables), with light and dark themes

<details>
<summary><b>Alarms, reviews and alerts</b> (hardware alarms, changes to review, login without RADIUS, notifications, summary report)</summary>

<br>

- **SNMPv2c hardware & reboot alerts** (System Settings switch, configurable poll interval and CPU % threshold): scheduled and on-demand polling detects **PSU Down**, **High CPU** (percentage at or above threshold), and **Unexpected reboots** (`sysUpTime` reset). Alerts appear in the notification bell and **Needs attention** (linking directly to the device's `#snmp` tab); PSU/CPU alerts clear automatically once sensors recover, while reboot alerts stay open until an operator or administrator acknowledges them (audited)
- **Hardware alarms** (System Settings switch, on by default): power supply, fan, temperature and CPU alarms that
  the devices write in their own syslog (Cisco, Huawei, Juniper ...) show in the notification bell and under
  **Needs attention**. Nothing is polled: the alarm closes when the device reports the part is fine again, or an
  administrator dismisses it. A CPU alarm needs a threshold set on the device (commands on **Device Setup**).
  A power supply, fan or temperature alarm also **rings**: a red panel, an alarm-clock sound on a loop (`static/sounds/hardware-alarm.mp3`, fetched only when it rings) and a flashing tab title on every
  open VAULT screen, and for whoever opens VAULT later, until an operator or administrator presses **Silence**
  (for everyone, in the audit trail; the alarm stays open until the device clears it). **Mute here** stops the
  sound in one browser only. The browser polls once a minute, also in a background tab; browsers allow sound
  only after a click or key press on the page, which the panel asks for. Switch: System Settings > Hardware
  alarms > Ring in the browser
- **Changes to review** (System Settings switch, on by default): every backup that saves a changed configuration
  shows in the bell and under **Needs attention** with the lines added and removed and who changed the device
  (Session Log). **Diff** opens the old and new version; operators mark one or all reviewed (audited). Counts and
  diffs hide passwords and keys from everyone but administrators; the first backup of a device is not a change
- **Login without RADIUS** (break-glass alert, System Settings switch, on by default): every minute VAULT compares
  the logins the devices write to syslog with the RADIUS Access-Accepts. A login with no Accept for that user on
  that device within 5 minutes used a local account - the emergency account when RADIUS was down, or someone
  bypassing RADIUS. Administrators see it in the bell and under **Needs attention** until they acknowledge it
  (audited). Only devices that logged in through RADIUS in the last 30 days are checked, and nothing is raised
  while RADIUS cannot be read
- Notification bell for failed backups, hardware alarms, changes to review, logins without RADIUS and other problems; optional Telegram or email alerts when a
  backup fails
- **Summary report:** a weekly or monthly PDF with backups, changes and RADIUS logins (still made when the
  RADIUS database is unreachable, with the login figures marked as unavailable)

</details>

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## Pages in the portal

| Menu | Page | What it is for |
|---|---|---|
| Overview | **Dashboard** | Everything at a glance: reachability, backup results, SNMP health &amp; reboots, what needs attention, recent changes, logins, system health |
| Network | **Device Inventory** | Add, edit and delete devices; live ping; back up one, a selection or all; assign SNMP profile; filter by online, offline or failed. Each device's page (`/devices/<id>`) has **Configuration Backups** and **Hardware &amp; Ports (SNMP)** tabs |
| | **Configuration Backups** | Every saved version per device and date: view, compare two versions, download (one or all as zip), Config search |
| | **Change Reports** | What changed on each device over a period, version by version; export CSV or PDF |
| Tools | **IP &amp; DAD Search** | Search IP addresses and subnets, review duplicates and manage ignored router pairs |
| Tools &gt; Rack Diagram | **Rack Elevation** | Interactive front/rear cabinet U-slot elevation diagram with live SNMP health badges and PDF export |
| | **Sites &amp; Cabinets** | Data center sites, rows/rooms, and rack cabinets with height (U) and power limits |
| | **Mounted Assets** | Search and manage all rack-mounted devices and hardware assets across cabinets |
| | **Space &amp; Power** | Rack U capacity and power budget utilization across all sites and cabinets |
| Operations | **Backup Jobs** | Every backup run with live progress, result counts, duration and the devices that need attention |
| | **Activity Logs** | Every backup attempt with its result and reason, plus the audit trail of every administrative change |
| Access Control &gt; RADIUS / AAA | **Users** | Device login accounts, their access level and the devices they may log in to |
| | **NAS** | Devices allowed to ask FreeRADIUS to authenticate a login, with their shared secret |
| | **Authentication Audit** | Every device login attempt: user, device, source address, accepted or rejected |
| | **Session Log** | Each device login as a session, with every command and configuration change, from the devices' syslog |
| | **Device Setup** | Copy-ready RADIUS, syslog, backup-account and read-only SNMPv2c CLI commands for each vendor |
| Administration | **User Management** | Portal users, their roles, and the sign-in history of the portal |
| | **System Settings** | Backup schedule, backup on configuration change, hardware &amp; SNMPv2c polling/thresholds, encrypted SNMPv2c profiles, changes to review, login without RADIUS, parallel SSH sessions, log retention, notifications |

RADIUS / AAA, User Management and System Settings are for administrators; see [Roles](#roles).

---

## Roles

| Role | Can do |
|---|---|
| **Viewer** | See devices, full saved configurations, reports, jobs and logs; cannot modify or download configuration backups |
| **Operator** | Viewer rights, plus edit devices and run backups. Adding devices and changing their addresses require an administrator in live inventory mode. Saved logins are for administrators. |
| **Administrator** | Everything, including deleting, RADIUS / AAA, users and settings |

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## Architecture

### System architecture

![System architecture](docs/architecture/diagrams/system-architecture.svg)

**How the parts work together**

1. **Portal:** people use the portal over HTTPS; nginx passes requests to the VAULT application, which keeps
   its data in the `dbms` database and manages RADIUS users and NAS clients in the `radius` database.
2. **Backups:** the background tasks sign in to each device over SSH, read the configuration (never change
   it) and save a new file only when the configuration changed. They also ping every device for the Dashboard.
3. **Device logins:** devices ask FreeRADIUS whether a user may log in; FreeRADIUS answers from the `radius`
   database and records every attempt. This keeps working while the web application restarts.
4. **Session Log:** devices send their syslog to the receiver, which turns logins, commands and changes into
   sessions in the `dbms` database.

The software behind each part is listed in [Technology stack](#technology-stack); ports and services in
[Ports and services](#ports-and-services).

### Database

Two PostgreSQL databases on the same server, reachable from localhost only. **`dbms`** holds everything the
portal shows: the device inventory, users, backup jobs and results, configuration changes, the Session Log,
alarms, ping history, settings and the audit trail. **`radius`** is shared with FreeRADIUS: its own tables
(`radcheck`, `radusergroup`, `radgroupreply`, `nas`, `radpostauth`, `radacct`) plus the VAULT tables that limit a
user to certain devices. FreeRADIUS reads it on every login, so a change in the portal applies on the next login.

![Database schema](docs/architecture/diagrams/database-er.svg)

### Code architecture (Clean Architecture)

The code is split into four layers, **domain ← application ← infrastructure / presentation**: one top-level
folder per layer, one folder per app inside. Dependencies point inwards only: the domain rules know nothing of
Django, the database or the network, and presentation reaches the rest only through `config/container.py`.
`python manage.py check_architecture` checks this.

![Clean Architecture](docs/architecture/diagrams/clean-architecture.svg)

**One request, file by file.** What happens when an operator presses **Backup now**:

![Backup now: one request through the layers](docs/architecture/diagrams/backup-now-flow.svg)

More: [docs/architecture/ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md) and [Project structure](#project-structure).

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## Technology stack

| Layer | Technology | Used for |
|---|---|---|
| Language and framework | Python 3.10+, Django 5.2 | Pages, JSON API, database access, sessions, CSRF protection, password hashing |
| Web serving | nginx (HTTPS) in front of Waitress; WhiteNoise | TLS, the application server, static files |
| Device access | Netmiko, Paramiko 4.0.0 (held for the SHA-1 SSH algorithms of older devices); pure-Python SNMPv2c (UDP 161) | SSH login, read-only backup commands, host-key checking; read-only SNMPv2c PSU/CPU/IF-MIB polling |
| Encryption | `cryptography` (Fernet) | Saved device passwords and SNMPv2c community strings |
| Databases | PostgreSQL 14+ with psycopg 3 | `dbms` (application) and `radius` (shared with FreeRADIUS) |
| AAA | FreeRADIUS 3 with the SQL module | Device logins and accounting |
| Reports | ReportLab; browser print to PDF | Weekly / monthly summary PDF; change and session reports |
| Browser | Plain JavaScript and CSS, SVG charts | No front-end framework, no build step, no third-party script or font |
| System | systemd, ufw, fail2ban, fping, unattended-upgrades | Services, firewall, brute-force protection, ping, security updates |

Python packages and their version limits are in [requirements.txt](requirements.txt).

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## Security

| Area | Protection at a glance |
|---|---|
| Transport and browser | HTTPS, HSTS and secure cookies when served over HTTPS, strict Content Security Policy |
| Sign-in | Hashed passwords, address blocked after 4 wrong passwords, rate limit, fail2ban, idle sign-out |
| Authorisation | Viewer / Operator / Administrator, checked on the server for every page and API call |
| Device access | Backup sends read-only commands only (allow-list); SSH host keys are checked; SNMPv2c uses GET/GETNEXT/GETBULK only (never SET) and honours `DBMS_ALLOWED_NETWORKS` |
| Stored secrets | Device passwords &amp; SNMPv2c communities encrypted with Fernet (key kept outside the database and Git; SNMP communities never returned to browsers); RADIUS passwords (8+ characters) SHA-512-crypt plus NT hash (MS-CHAPv2) |
| Network | Verify firewall rules against NAS Clients. Syslog source filtering alone cannot authenticate devices. |
| Traceability | Portal audit trail, Authentication Audit, Session Log |

<details>
<summary><b>Security in detail</b> (portal, device credentials, RADIUS, Session Log, server)</summary>

<br>

**Portal**
- HTTPS with HSTS, secure cookies, a strict Content Security Policy, no-sniff and clickjacking protection
- Passwords hashed by Django, minimum 12 characters
- 4 wrong passwords from one address block that address for 5 minutes (any username). The visitor's real
  address is used, also behind nginx; nobody outside can fake it with a header
- A browser that signed in as a user before is not stopped by a block of its whole address (colleagues behind
  one office NAT address are not locked out by someone else's guessing); per-username limits still apply:
  5 wrong passwords per address and username, 15 per username from anywhere
- nginx rate-limits the login page; fail2ban bans addresses that keep failing
- Idle sign-out after 15 minutes (configurable)
- Role-based access; RADIUS / AAA and user management are for administrators only
- CSRF protection on every form; every sign-in and change is recorded with time, user and IP

**Device credentials, SNMPv2c and backups**
- Device SSH passwords and SNMPv2c community strings are encrypted with Fernet. Keep `data/secret.key` out of Git
  and protect its recovery copies with independent encryption.
- Saved passwords and RADIUS shared secrets are hidden until **Show** is pressed, and revealing one is logged; SNMPv2c community strings are write-only and are never exposed back in any API response or UI screen
- Every SNMPv2c query pins the resolved target IP and enforces `DBMS_ALLOWED_NETWORKS` (`core/netguard.py`)
- Every saved configuration has a SHA-256 checksum

**RADIUS**
- UDP 1812 / 1813 is open only to devices on the NAS Clients list; the firewall is updated by a root-owned
  script that takes no arguments, so the website cannot choose a firewall rule
- User passwords are never stored in clear text, so the `radius` database and its backups hold no readable
  password. Each password is kept twice: SHA-512-crypt (`Crypt-Password`) for
  PAP logins (SSH / Telnet on Cisco, Huawei, Juniper, FortiGate ...) and the NT hash (`NT-Password`) for
  MS-CHAP / MS-CHAPv2, which MikroTik RouterOS uses for its management logins (SSH, Winbox, web). CHAP does
  not work. The NT hash is unsalted, so keep the `radius` database and its backups private
- User passwords need at least 8 characters
- Shared secrets are 24 random characters per device when generated; a typed one needs at least 12 characters
- BlastRADIUS (CVE-2024-3596): the installer sets `require_message_authenticator = auto` and
  `limit_proxy_state = auto` in FreeRADIUS (`deploy/radius/enable_blastradius.sh`); needs FreeRADIUS 3.2.5 or a
  package with the fix, otherwise the installer says to update it. Keep RADIUS on a management network or VPN
  where you can, and update device firmware so devices send and check Message-Authenticator
- Every device login is recorded in Authentication Audit, without the password: the packaged FreeRADIUS query
  writes the typed password of every PAP login into `radpostauth.pass`; the installer changes it to write an
  empty value and clears the passwords already stored (`deploy/radius/enable_login_log.sh`)
- Accepted logins are kept as long as **System Settings > Keep logs and backup files for** (Forever, 12, 24 or 48 months); rejected ones are kept for 24 hours only (an hourly clean-up)

**Session Log (syslog)**
- The receiver runs as the unprivileged `vault` user; systemd gives it only the right to use port 514
- TCP and UDP 514 are open in the firewall only for NAS Clients, and the receiver also drops every message
  from any other address
- TCP makes off-path source forgery harder. Neither UDP nor plain TCP authenticates senders or encrypts messages.
  Recent TCP activity suppresses UDP copies from the same address. Review each sender before choosing TCP-only
  or [exact-address filtering](docs/operations/SSH_TRUST.md#syslog-and-audit). Keep management traffic isolated.
- Each allowed message is counted. The parser normally handles up to 2,000 messages per device per second
  (set `DBMS_SYSLOG_RATE_PER_SECOND` to tune it, or 0 to remove the per-device limit); a global 50,000/s limit
  protects the process from storms with a bounded reserve for audit actions and hardware alarms.
  Skipped classifications and overflow are counted as drops; keep receiver health under observation.
  Ordinary device messages are counted with the last redacted unrecognized sample, not retained as a raw archive.
  Parsed user actions are stored without time-only deduplication. A bounded private spool persists redacted
  batches before DB delivery and replays them after a receiver restart. A DB receipt prevents duplicate application
  of the same committed batch; UDP, uncheckpointed records, full spool or disk failure can still cause loss.
- TCP: at most 4 open connections per device, 4,000 total by default; higher capacity requires a validated
  `DBMS_SYSLOG_TCP_TOTAL` and file-descriptor budget. A connection silent for an hour is closed (the device
  opens a new one). See [durability and capacity sizing](docs/operations/SYSLOG_DURABILITY.md).
- Cisco: the event manager applet from Device Setup catches view commands only (show, ping, configure, ...),
  so a password typed in a configuration command never leaves the device in clear text; configuration
  commands come from the archive log with `hidekeys`
- Kept as long as **System Settings > Keep logs and backup files for** (Forever, 12, 24 or 48 months; a daily clean-up)

**Server**
- Runs as an unprivileged `vault` user; automatic security updates are enabled
- `.env` and `data/` are excluded from Git, so a clone never contains secrets

</details>

> [!IMPORTANT]
> **Known limitations** (plan around these)
>
> - The default HTTPS choice is self-signed. Choose the installer's trusted public-IP/domain option or an
>   organization-managed CA, and keep the portal on a management network or VPN.
> - RADIUS shared secrets must be readable by FreeRADIUS, so protect the `radius` database and its backups
> - A read-write level on a device can delete configuration; rely on the Session Log and the saved versions
> - Cisco view commands appear in the Session Log only on models whose software supports the event manager applet
> - Where several people share one account and the device log carries no address, commands are attributed to the
>   most recently active session
> - One server is one point of failure: keep a local administrator account on every device
> - Use an isolated management network. Syslog is plaintext. SSH defaults to first-use trust for new unmanaged
>   endpoints. [Approve host fingerprints](docs/operations/SSH_TRUST.md) before enabling verified-only SSH.
> - People behind one shared address who have not signed in from that browser before wait 5 minutes while that
>   address is blocked

The current security review, with every finding and its status: [docs/security/AUDIT_REPORT.md](docs/security/AUDIT_REPORT.md).

To report a security problem, see [SECURITY.md](SECURITY.md).

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## Requirements

| | |
|---|---|
| Server | Ubuntu 22.04 / Debian 12 or newer (64-bit; Python 3.10+), with internet access during installation |
| Network | The server reaches devices on **SSH (TCP 22)**, **ICMP**, and **SNMPv2c (UDP 161)**; devices reach the server on **UDP 1812 / 1813** for RADIUS and **TCP or UDP 514** for Session Log (syslog) |
| Browser | Any current browser; users reach the server on **TCP 443** |

Everything else (Python packages, PostgreSQL, FreeRADIUS, nginx, fping, fail2ban) is installed by the installer.

---

## Ports and services

| Port | Direction | Used by | Open to |
|---|---|---|---|
| TCP 443 (and 80 for the certificate) | users → server | nginx, the portal | users |
| TCP 22 | server → devices | SSH backups (read only) | the devices |
| UDP 161 | server → devices | SNMPv2c health &amp; IF-MIB polling (read only) | the devices |
| ICMP | server → devices | reachability monitor | the devices |
| UDP 1812 / 1813 | devices → server | FreeRADIUS logins and accounting | NAS Clients only (firewall) |
| TCP 514 (preferred) and UDP 514 | devices → server | Session Log syslog receiver | NAS Clients only (firewall and receiver) |

| systemd service | What it runs |
|---|---|
| `vault` | the web application (Waitress) and its background tasks: schedule, ping monitor, SNMPv2c poller, retry queue, daily clean-up |
| `vault-syslog` | the Session Log syslog receiver |
| `freeradius` | device logins (RADIUS), independent of the web application |
| `nginx` | HTTPS in front of the application |
| `postgresql` | the `dbms` and `radius` databases (TCP 5432, localhost only) |

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## Installation

### 1. Get the code

```bash
sudo apt update && sudo apt install -y git
git clone https://github.com/ahsanulhaqueromman/VAULT.git BdREN-VAULT
cd BdREN-VAULT
```

> If the repository is private, Git asks for a username and a **personal access token** (GitHub →
> Settings → Developer settings → Personal access tokens), not your GitHub password.

### 2. Run the installer

```bash
sudo bash deploy/install.sh
```

On a new server it asks a few questions once:

| Question | Notes |
|---|---|
| Address people will use | Public or private IP address, or a domain name; both kinds of address keep working |
| Database password | Press Enter to generate one |
| First administrator | Username and password (12 characters or more) |
| Install FreeRADIUS, HTTPS, firewall? | Each defaults to yes |

It then does the rest on its own:

1. System packages, a `vault` service user and the program in `/opt/vault`
2. Python virtual environment and dependencies
3. PostgreSQL with the `dbms` database, migrations and the first administrator
4. FreeRADIUS with its own `radius` database, the SQL module and VAULT's policies
5. RADIUS extras: device and source-address logging for logins, instant new NAS devices and a
   firewall that opens UDP 1812/1813 only for NAS clients
6. nginx on HTTPS (self-signed certificate until a domain is set), the `vault` systemd service
7. Hardening: login rate limit, fail2ban, automatic security updates
8. A final health check

Passwords that the installer generates are stored only in `/opt/vault/.env`.

The program folder and the service user can be changed with two variables (the defaults are
`/opt/vault` and `vault`). Use the same values for every later update:

```bash
sudo APP_DIR=/opt/dbms SVC_USER=dbms bash deploy/install.sh
```

### 3. Open the portal

```
https://<server-address>/
```

Sign in with the administrator you created. If you chose the default self-signed HTTPS certificate,
resolve the browser's trust warning before entering credentials.

### 4. Optional: trusted HTTPS for a public IP or domain

Select `trusted-ip` or `trusted-domain` in the installer. Both use free Let's Encrypt certificates
and automatic renewal; IP mode needs Certbot 5.4+ and uses six-day certificates. Public validation
requires reachable port 80; use port 443 for HTTPS. A DNS hostname needs working DNS records.
For an existing installation, see [HTTPS setup and verification](docs/operations/DEPLOY.md#https-choices-public-ip-dns-domain-private-network).
Private management networks can use their organization's internal CA instead.

#### Install VAULT on Android

Open VAULT in Chrome using an HTTPS address trusted by the phone. If Chrome shows **Not secure**,
resolve the certificate warning before signing in. Use the name or address covered by the certificate.

When Chrome offers installation, tap **Install VAULT** on the sign-in screen or in the account menu.
You can also use [Chrome's install menu](https://support.google.com/chrome/answer/9658361?co=GENIE.Platform%3DAndroid&hl=en).
The home screen icon launches VAULT in a separate window. It requires a connection to the server.
The dashboard uses the existing session and asks you to sign in again when it expires.

### 5. Prepare the devices

- Create a backup account on each device that can **view the full configuration but not change it**.
  A plain read-only level often returns only part of the configuration; see the per-vendor commands in
  [docs/operations/DEPLOY.md](docs/operations/DEPLOY.md#backup-account-on-the-devices).
- Add the devices under **Device Inventory** (one IP, several IPs separated by commas, or an imported IP list).
- For RADIUS, add each device under **NAS Clients** and apply the commands from **Device Setup**.

> [!WARNING]
> **Keep one local administrator account on every device**, so you are never locked out if RADIUS is
> unreachable.

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## Configuration

Settings live in `/opt/vault/.env`; [.env.example](.env.example) documents every option. The most common:

| Setting | Default | Purpose |
|---|---|---|
| `DJANGO_ALLOWED_HOSTS` | set by installer | Addresses and domains the portal answers on |
| `DBMS_DB_*` | set by installer | Application database connection |
| `RADIUS_DB_*` | set by installer | FreeRADIUS database connection |
| `DBMS_MAX_WORKERS` | `50` | Maximum parallel SSH sessions (up to 200) |
| `DBMS_SESSION_MINUTES` | `15` | Idle sign-out time |
| `DBMS_PING_SECONDS` | `300` (from `.env.example`) | Reachability monitor interval in seconds (`0` turns it off) |
| `DBMS_SNMP_WORKERS` | `5` | Maximum parallel SNMPv2c polling workers (1 to 64) |
| `DBMS_ALLOWED_NETWORKS` | `inventory` | SSH, ping and SNMPv2c follow the saved IPs and hostnames. Explicit CIDRs select manual mode. [Deployment and migration](docs/operations/DEPLOY.md#restrict-device-destinations-vaultw005) |
| `SYSLOG_PORT` | `514` | Port (TCP and UDP) of the Session Log syslog receiver (run `deploy/maintenance/enable_syslog.sh` after a change) |
| `DBMS_SSH_ENROLLMENT` | `compat` | `verified` requires independent approval of every SSH endpoint and enabled host-key checks |
| `DBMS_SYSLOG_EXACT_ONLY` | `0` | `1` ignores NAS network ranges for syslog, retaining individual addresses |
| `DBMS_SYSLOG_UDP` | `1` | `0` stops listening on UDP, once every device sends its syslog over TCP |
| `DBMS_SYSLOG_TCP_TOTAL` | `4000` | Persistent TCP connection cap; validate OS descriptors/memory before increasing |
| `DBMS_SYSLOG_STATS_SOURCES` | `10000` | Bounded distinct source accounting in a buffer/per-second window |
| `DBMS_SYSLOG_SPOOL_MIB` | `256` | Durable SQLite main-file cap (16–4096 MiB; 0 explicitly disables spool) |
| `DBMS_FORCE_HTTPS` | set by installer with HTTPS | Redirects to HTTPS; also turns on secure cookies and HSTS |
| `DBMS_TELEGRAM_*`, `DBMS_ALERT_EMAILS`, `DBMS_EMAIL_*` | not set | Optional backup-failure alerts by Telegram or email |

Backup schedule, backup on configuration change, parallel sessions and retention are changed in the portal under
**System Settings**.
After editing `.env`, run `sudo systemctl restart vault`.

---

## Updating

```bash
cd ~/BdREN-VAULT
git remote -v          # must show https://github.com/ahsanulhaqueromman/VAULT.git
git pull
sudo bash deploy/install.sh
```

A clone made before the repository was renamed still points at the old address; fix it once with
`git remote set-url origin https://github.com/ahsanulhaqueromman/VAULT.git`.

Run it in your clone (the home folder), never in `/opt/vault`: the installer builds `/opt/vault` from the clone.
An update keeps `.env`, `data/` (saved configurations and keys) and both databases. It replaces the program
files, migrates the database and restarts the services, including the Session Log receiver and its firewall
rules. The previous version is saved in
`/var/backups/vault/` and restored automatically if the update fails. Afterwards, reload the portal once
with **Ctrl+F5**.

The history of changes is the Git log (`git log --oneline`).

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## Operations

| Task | Command |
|---|---|
| Service status | `systemctl status vault vault-syslog freeradius nginx --no-pager` |
| Syslog receiver log | `sudo journalctl -u vault-syslog -n 50 --no-pager` |
| Application log | `sudo journalctl -u vault -n 100 --no-pager` |
| Health check | `curl -k https://127.0.0.1/healthz` |
| RADIUS levels check | `sudo bash /opt/vault/deploy/radius/check_levels.sh` |
| FreeRADIUS capacity check | `sudo bash /opt/vault/deploy/radius/check_capacity.sh` |
| FreeRADIUS configuration | `sudo freeradius -XC` |

For problems, see **[docs/operations/TROUBLESHOOTING.md](docs/operations/TROUBLESHOOTING.md)**.

### Disaster-recovery backup

Set `DBMS_DR_GPG_RECIPIENT` to the fingerprint of an existing recovery public key in root's GPG keyring.
Keep the private key off this server. Check existing scheduled jobs before upgrading. Without a recipient,
the job exits before creating any dumps unless you explicitly pass `--allow-plaintext` for protected storage.

```bash
sudo bash /opt/vault/deploy/maintenance/backup_vault.sh            # add --with-configs to include saved configurations
```

The default local job includes the app database, configured RADIUS database and available key files.
Use [`--for-transfer`](docs/operations/SSH_TRUST.md#encrypted-recovery) for an encrypted set including configurations.
Schedule an independent transfer of only the completed set. Older files in `/var/backups/vault-dr/` may be plaintext.
Without `secret.key`, saved device passwords cannot be recovered.

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## Data and retention

The dashboard reports successful collections and verified snapshots separately. An unchanged
collection can refer to an older snapshot. A successful check confirms that the referenced file
could be read, decrypted when applicable, checked for obvious truncation and matched to its checksum.
Device restoration still requires a separate recovery exercise. See [verification and planned reductions](docs/architecture/BACKUP_RELIABILITY.md#snapshot-verification).


| What | Where |
|---|---|
| Saved configurations | `/opt/vault/data/backups/<device>/<year>/<month>/<day>/`, each file with a SHA-256 checksum |
| Encryption key for device passwords | `/opt/vault/data/secret.key` (never in Git; back it up) |
| Application data (devices, logs, users, Session Log) | PostgreSQL database `dbms` |
| RADIUS users, NAS clients, login records | PostgreSQL database `radius` |
| Settings and generated passwords | `/opt/vault/.env` |

**System Settings > Keep logs and backup files for** sets one period for every log: **Forever**, 12, 24 or
48 months. A daily clean-up then deletes, older than that period:

- Activity Logs entries
- saved configuration versions (the newest version of every device is always kept)
- Session Log entries
- accepted logins in Authentication Audit
- the audit trail (who changed what in VAULT, and the RADIUS admin log)

Activity Logs follow the selected age limit regardless of row count. The latest saved or unchanged
entry for each IP is retained for collection history. **Forever** disables age-based cleanup.
Version limits apply separately to snapshot files. A snapshot protected before an approved reduction
survives automatic cleanup until explicitly deleted by an administrator.
Rejected RADIUS logins still expire after **24 hours**.
Expired sign-in sessions are removed once a day as well.

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## Project structure

VAULT follows **Clean Architecture**: four layers, one top-level folder each, and inside each layer one folder per
feature (`accounts`, `audit`, `devices`, `backups`, `scheduling`, `monitoring`, `snmp`, `racks`, `radius`, `commandlog` = Session
Log). Dependencies point inwards only; `python manage.py check_architecture` (and the unit tests) enforce it.

```
VAULT/  (cloned as BdREN-VAULT)
├── domain/                   1 INNER  Business rules. Pure Python: no Django, no database, no network
│   └── <feature>/            entities.py, rules.py, ports.py (interfaces), vendors.py, secret_masking.py,
│                             command_policy.py, syslog_parsers.py, radius_events.py, snmp/{codec,mib}.py ...
├── application/              2 Use cases: add a device, poll SNMPv2c, manage racks, sign in ... (uses domain only)
│   └── <feature>/use_cases.py
├── infrastructure/           3 OUTER  Talks to the world: PostgreSQL, FreeRADIUS, SSH, SNMPv2c, files, syslog, the OS
│   └── <feature>/            models.py + migrations/ (tables), selectors.py / queries.py (reads),
│                             repositories.py / adapters.py (implement the ports), services.py (work with I/O),
│                             ssh_client.py, snmp/client.py, backup_jobs.py, syslog_receiver.py, pdf_report.py ...
├── presentation/             4 OUTER  What the user sees and the /api/ addresses
│   ├── <feature>/            views.py (request in, JSON out), urls.py, serializers.py
│   ├── templates/            HTML: base.html (frame of every screen), one folder per screen, components/
│   └── static/               css/, js/core/ (shared), js/pages/ (one per screen), img/
├── config/                   settings/, urls.py, wsgi.py, container.py (composition root: wires it together),
│                             background.py (starts the periodic work)
├── core/                     Shared kernel: page registry, @api role check, errors, middleware, encryption,
│                             the architecture check, manage.py commands
├── tests/unit/               Fast tests of the rules and use cases (no database)
├── manage.py  requirements.txt
├── deploy/                   Server scripts: install.sh, uninstall.sh, maintenance/, systemd/, nginx/,
│                             radius/ (FreeRADIUS), build/ (release zip)   - see deploy/README.md
├── docs/                     Guides (index: docs/README.md)
│   ├── architecture/         ARCHITECTURE, FILE_GUIDE, BACKUP_RELIABILITY, diagrams/
│   ├── operations/           DEPLOY, GIT-INSTALL, TROUBLESHOOTING, setup guide (PDF)
│   ├── project/              Project report (DOCX) and presentation (PPTX)
│   └── security/             AUDIT_REPORT
├── README.md  SECURITY.md  CONTRIBUTING.md
├── .env.example              Settings template (the real .env sits here on a server, never in git)
└── data/  logs/  staticfiles/   Made at run time on the server (backups, keys, logs); not source code
```

<details>
<summary><b>Clean Architecture names, the four layers, and Backup now file by file</b></summary>

<br>

The usual Clean Architecture names, and where they are in VAULT:

| Clean Architecture | VAULT |
|---|---|
| Entities, value objects | `domain/<feature>/entities.py` |
| Business rules, domain errors | `domain/<feature>/rules.py`, `domain/shared/errors.py` |
| Repository interfaces (ports) | `domain/<feature>/ports.py` |
| Use cases (commands and queries) | `application/<feature>/use_cases.py` |
| Persistence: database, migrations, repositories | `infrastructure/<feature>/models.py`, `migrations/`, `repositories.py`, `selectors.py` |
| External services: SSH, FreeRADIUS, syslog, ping, files | `infrastructure/<feature>/ssh_client.py`, `services.py`, `syslog_receiver.py` ... |
| Security: encryption, sign-in | `infrastructure/shared/secret_box.py`, `core/crypto.py`, `infrastructure/accounts/` |
| Controllers / endpoints | `presentation/<feature>/views.py` + `urls.py` |
| Middleware | `core/middleware.py` |
| Composition root (dependency injection) | `config/container.py` |
| UI: pages, components, styles | `presentation/templates/`, `presentation/static/js/`, `presentation/static/css/` |

| Layer | Folder | Main job | May use |
|---|---|---|---|
| Domain | `domain/` | The rules, pure Python, unit-tested without a database | the standard library only |
| Application | `application/` | Use cases, working through ports | `domain/` |
| Infrastructure | `infrastructure/` | Django apps and migrations, SQL, SSH, backup files, FreeRADIUS, the OS | anything but `presentation/` |
| Presentation | `presentation/` | Views and `/api/` addresses, HTML templates, CSS and JavaScript; passwords never leave the server | `domain/`, `core/`, the rest via `config/container.py` |

**Example: Backup now, file by file** (diagram: [docs/architecture/diagrams/backup-now-flow.svg](docs/architecture/diagrams/backup-now-flow.svg))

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

</details>

More in [docs/architecture/ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md). Server scripts: [deploy/README.md](deploy/README.md).
A file-by-file guide is in [docs/architecture/FILE_GUIDE.md](docs/architecture/FILE_GUIDE.md).

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## Documentation

| Document | Contents |
|---|---|
| [docs/operations/VAULT-Setup-and-Install-Guide.pdf](docs/operations/VAULT-Setup-and-Install-Guide.pdf) | Step-by-step setup and installation guide |
| [docs/bn/QUICKSTART.md](docs/bn/QUICKSTART.md) | Quick-start guide in Bangla (বাংলা): install, first sign-in, first device and backup |
| [docs/operations/DEPLOY.md](docs/operations/DEPLOY.md) | Install, update, domain, checks, disaster-recovery backup |
| [docs/operations/TROUBLESHOOTING.md](docs/operations/TROUBLESHOOTING.md) | Commands to find and fix common problems |
| [docs/operations/GIT-INSTALL.md](docs/operations/GIT-INSTALL.md) | Install and update from Git, moving data from an old server |
| [docs/architecture/ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md) | How the parts fit together, the four layers |
| [docs/architecture/diagrams/](docs/architecture/diagrams) | Diagrams: [system architecture](docs/architecture/diagrams/system-architecture.svg), [database schema](docs/architecture/diagrams/database-er.svg), [Clean Architecture](docs/architecture/diagrams/clean-architecture.svg), [Backup now, file by file](docs/architecture/diagrams/backup-now-flow.svg) |
| [docs/architecture/BACKUP_RELIABILITY.md](docs/architecture/BACKUP_RELIABILITY.md) | SSH behaviour and the retry queue |
| [docs/architecture/FILE_GUIDE.md](docs/architecture/FILE_GUIDE.md) | Which file does what |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Running locally, adding a page, API or vendor, release checklist |
| [SECURITY.md](SECURITY.md) | Security model and how to report a problem |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | How we work together in issues and pull requests |
| [docs/project/](docs/project) | [Project report (DOCX)](docs/project/BdREN-VAULT-Project-Report.docx) and [presentation (PPTX)](docs/project/BdREN-VAULT-Presentation.pptx) |

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## FAQ

<details>
<summary><b>What is BdREN VAULT?</b></summary>

An open-source, self-hosted web portal for network teams that combines network configuration backup (NCM),
SNMP hardware and port monitoring, DCIM rack diagrams, RADIUS / AAA device access control and a Session Log of
every device login.

</details>

<details>
<summary><b>How do I back up Cisco, Huawei, Juniper or MikroTik configurations automatically?</b></summary>

Add the device with its SSH credentials and set the backup schedule under System Settings. VAULT logs in over
read-only SSH (Netmiko), saves the running configuration, keeps every version and shows a line-by-line diff of
what changed. See [Configuration backup](#configuration-backup).

</details>

<details>
<summary><b>Is VAULT an alternative to RANCID or Oxidized?</b></summary>

Yes, for configuration backup and change tracking, with a web UI, roles, secret masking and audit log. VAULT also
adds SNMP monitoring, rack elevation (DCIM) and FreeRADIUS AAA in the same portal.

</details>

<details>
<summary><b>Can VAULT change device configuration?</b></summary>

No. VAULT is read-only by design: SSH backups use a read-only command allow-list and SNMPv2c uses only
`GET` / `GETNEXT` / `GETBULK`, never `SET`.

</details>

<details>
<summary><b>What do I need to install it?</b></summary>

An Ubuntu 22.04+ or Debian 12+ server. One command, `sudo bash deploy/install.sh`, installs PostgreSQL,
FreeRADIUS, nginx (HTTPS) and the portal. See [Installation](#installation).

</details>

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## License

BdREN VAULT is open source under the [MIT License](LICENSE): use it, change it and share it, also in your own
network, as long as the copyright notice stays with the code. It comes without any warranty.

Contributions are welcome: read [CONTRIBUTING.md](CONTRIBUTING.md), and report security problems privately as
described in [SECURITY.md](SECURITY.md).

Not covered by the MIT License:

- the **BdREN name and logo** (`presentation/static/img/bdren-logo.png`), which belong to the Bangladesh Research
  and Education Network; replace them with your own when you run VAULT for another organization
- the **vendor logos** in `presentation/static/img/vendors/` (Cisco, Huawei, Juniper, MikroTik, Fortinet), which
  are trademarks of their owners and are shown only to name the device type
- the **Inter** font in `presentation/static/fonts/`, under the SIL Open Font License 1.1
  ([Inter-LICENSE.txt](presentation/static/fonts/Inter-LICENSE.txt))

<p align="right"><sub><a href="#top">↑ Back to top</a></sub></p>

---

## Author

<table>
<tr>
<td align="center" width="96"><img src="presentation/static/img/bdren-logo.png" alt="BdREN" width="64"></td>
<td>

**Md. Ahsanul Haque**<br>
Sub-Assistant Engineer (Core)<br>
Bangladesh Research and Education Network (BdREN)

<sub>Designed and developed BdREN VAULT: network configuration backup, SNMPv2c hardware &amp; port monitoring, DCIM rack elevation, RADIUS / AAA access control and Session Log.</sub>

</td>
</tr>
</table>

---

<div align="center">

**BdREN** · Network Infrastructure Management · *Backup Today… Ensure Tomorrow…*

<sub>network automation · network configuration backup · NCM · config diff · SNMP monitoring · DCIM · rack elevation ·
RADIUS · AAA · FreeRADIUS · Django · PostgreSQL · Netmiko · Cisco · Huawei · Juniper · MikroTik · Fortinet · OLT · NOC</sub>

<sub><a href="#top">↑ Back to top</a></sub>

</div>
