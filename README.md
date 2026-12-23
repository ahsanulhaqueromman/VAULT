# BdREN VAULT

<div align="center">

<img src="presentation/static/img/bdren-logo.png" alt="BdREN VAULT" width="110">

### Network backup, monitoring, DCIM, and AAA - unified in one self-hosted platform

**Backup Today. Ensure Tomorrow.**

[![Tests](https://github.com/ahsanulhaqueromman/VAULT/actions/workflows/browser-smoke.yml/badge.svg?branch=main)](https://github.com/ahsanulhaqueromman/VAULT/actions/workflows/browser-smoke.yml)
[![Security](https://github.com/ahsanulhaqueromman/VAULT/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/ahsanulhaqueromman/VAULT/actions/workflows/security.yml)
[![Clean Architecture](https://img.shields.io/badge/architecture-clean%20architecture-0f766e?style=flat-square)](docs/architecture/ARCHITECTURE.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-16a34a?style=flat-square)](LICENSE)

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#requirements)
[![Django](https://img.shields.io/badge/Django-5.2-092E20?style=flat-square&logo=django&logoColor=white)](#technology-stack)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-14%2B-4169E1?style=flat-square&logo=postgresql&logoColor=white)](#requirements)
[![FreeRADIUS](https://img.shields.io/badge/FreeRADIUS-3.x-D22128?style=flat-square)](#radius--aaa)
[![Ubuntu / Debian](https://img.shields.io/badge/Ubuntu%20%2F%20Debian-supported-E95420?style=flat-square&logo=ubuntu&logoColor=white)](#requirements)

[Overview](#overview) -
[Features](#features) -
[Quick start](#quick-start) -
[Security](#security) -
[Documentation](#documentation)

<br>

<a href="docs/screenshots/dashboard.png">
  <img src="docs/screenshots/dashboard.png" alt="BdREN VAULT network operations dashboard" width="920">
</a>

</div>

---

## Overview

**BdREN VAULT** is an open-source, self-hosted network operations platform built for network, infrastructure,
and NOC teams. It brings configuration backup, network monitoring, DCIM rack management, RADIUS/AAA access,
and session auditing into one secure web portal.

VAULT is read-only with respect to managed devices: configuration backups use an approved SSH command policy,
and SNMP monitoring uses read-only `GET`, `GETNEXT`, and `GETBULK` operations - never SNMP `SET`.

| Capability | What VAULT provides |
|---|---|
| Configuration backup | Scheduled and on-demand SSH backups, version history, line-by-line diffs, change reports, and secret masking |
| SNMP monitoring | PSU, CPU, reboot, interface, and port telemetry using the standard MIB ecosystem |
| DCIM / rack diagrams | Sites, cabinets, rack elevations, mounted assets, capacity planning, and elevation PDF exports |
| RADIUS / AAA | FreeRADIUS authentication, role- and device-based access, NAS management, accounting, and session visibility |
| Session logging | Device logins, commands, configuration changes, and logout events collected from syslog |
| Operations | Dashboard, alerting, backup jobs, activity/audit logs, scheduled retention, exports, and disaster-recovery support |

---

## Features

### Configuration backup

- SSH-based running configuration collection for Cisco, Huawei, Juniper, MikroTik, Fortinet, Arista,
  HPE, BDCOM, V-SOL, TP-Link, and generic SSH platforms
- Daily, interval, monthly, or on-demand schedules
- Automatic backup after successful device inventory changes
- Unchanged configurations are skipped; changed configurations create preserved versions
- SHA-256 checksums, retry queues, shrink protection, and backup-failure alerts
- Side-by-side configuration diffs and CSV/PDF change reports
- Config search across all newest or previous saved configurations

### SNMP hardware and port monitoring

- Pure-Python read-only SNMPv2c implementation
- Power supply status and PSU-down alerts
- CPU utilization monitoring with configurable thresholds
- Physical interface and live IF-MIB port status
- Link speed and In/Out error/discard visibility
- Unexpected reboot detection and acknowledgment
- Fernet-encrypted, reusable SNMP community profiles
- Vendor setup commands for Cisco, Huawei, Juniper, and MikroTik

### Rack diagram and DCIM

- Interactive 19-inch / 23-inch rack front and rear elevations
- Drag and drop rack-unit placement
- Site, room, cabinet, and mounted asset management
- U-space and power capacity tracking
- SNMP hardware synchronization
- Print-ready rack elevation PDF exports

### RADIUS / AAA

- Super-admin, read-write, and read-only access levels
- Per-user device and device-type restrictions
- Dynamic NAS client support
- FreeRADIUS authentication, rejection, and accounting records
- Deactivation, activation, password, NAS secret, and access-level management
- PAP, MS-CHAPv2, and vendor-specific privilege mapping
- Break-glass and login-without-RADIUS detection

### Session and configuration change visibility

- Syslog receiver for device login and command events
- Sessions linked by user, device, source address, and time
- Configuration change attribution when available
- Hardware alarm and PSU/fan/temperature monitoring
- Config-review workflow for operators and administrators
- Unified notification bell and dashboard attention queue

### Portal and operations

- Responsive light and dark interface
- Installable web app with PWA support
- Viewer, Operator, and Administrator roles
- Audit trail for administrative actions
- ICMP reachability and response-time monitoring
- Backup jobs, activity logs, reports, and system health
- Optional Telegram and email backup-failure notifications
- Configurable data and log retention

---

## Screenshots

<div align="center">
<table>
  <tr>
    <td align="center" width="50%">
      <a href="docs/screenshots/dashboard.png">
        <img src="docs/screenshots/dashboard.png" alt="VAULT Dashboard">
      </a>
      <br><strong>Network Operations Dashboard</strong>
    </td>
    <td align="center" width="50%">
      <a href="docs/screenshots/configuration-backups.png">
        <img src="docs/screenshots/configuration-backups.png" alt="VAULT Configuration Backups">
      </a>
      <br><strong>Configuration Backup and Diff</strong>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <a href="docs/screenshots/session-log.png">
        <img src="docs/screenshots/session-log.png" alt="VAULT Session Log">
      </a>
      <br><strong>Session Log</strong>
    </td>
    <td align="center" width="50%">
      <a href="docs/screenshots/radius-users.png">
        <img src="docs/screenshots/radius-users.png" alt="VAULT RADIUS Users">
      </a>
      <br><strong>RADIUS Users and Access Levels</strong>
    </td>
  </tr>
</table>
</div>

> Screenshots use test data and documentation-range addresses. They may be refreshed using
> [`docs/screenshots/capture.py`](docs/screenshots/capture.py).

---

## Quick start

### Production installation

**Supported hosts:** Ubuntu 22.04+ or Debian 12+, 64-bit, with Python 3.10+.

```bash
sudo apt update
sudo apt install -y git

git clone https://github.com/ahsanulhaqueromman/VAULT.git BdREN-VAULT
cd BdREN-VAULT

sudo bash deploy/install.sh
```

Open:

```text
https://<server-address>/
```

The installer can provision PostgreSQL, FreeRADIUS, nginx, systemd services, firewall rules,
Fail2ban, automatic updates, and an initial administrator account.

For a domain and a trusted certificate:

```bash
sudo bash /opt/vault/deploy/maintenance/set-domain.sh backup.example.com you@example.com
```

The DNS A record must point to the server and ports `80` / `443` must be reachable.

### Local Docker development

Docker Compose is for development only. Production deployments use `deploy/install.sh`.

```bash
cp .env.example .env
# Set POSTGRES_PASSWORD, DBMS_DB_PASSWORD, and RADIUS_DB_PASSWORD
docker compose up --build
```

Open:

```text
http://127.0.0.1:8000
```

Database ports and application ports are bound to localhost by default. Do not expose the development Compose
stack directly to untrusted networks.

---

## Supported devices

| Vendor | Platforms |
|---|---|
| Cisco | IOS, IOS-XE, NX-OS, ASA |
| Huawei | VRP, CloudEngine, SmartAX OLT |
| Juniper | Junos |
| MikroTik | RouterOS |
| Fortinet | FortiOS / FortiGate |
| Arista | EOS |
| HPE | Comware |
| BDCOM | Switch / OLT |
| V-SOL | OLT / switch |
| TP-Link | Omada / JetStream |
| Other | Generic SSH devices with a compatible CLI |

Use a read-only backup account that can display the complete running configuration. Plainly restricted or
partial-authorization users may cause incomplete backups.

---

## Requirements

| Requirement | Details |
|---|---|
| Server OS | Ubuntu 22.04+ or Debian 12+ |
| Python | 3.10+ |
| Database | PostgreSQL 14+ |
| Web server | nginx, Waitress, and WhiteNoise |
| AAA | FreeRADIUS 3 |
| SSH backups | TCP 22 from the VAULT server to managed devices |
| SNMP polling | UDP 161 from the VAULT server to managed devices |
| RADIUS | UDP 1812 / 1813 from NAS devices to the VAULT server |
| Syslog | TCP 514 preferred; UDP 514 supported |
| Browser | Modern Chrome, Edge, Firefox, or Safari |
| Portal HTTPS | TCP 443 for users |

All Python dependencies and pinned versions are listed in [`requirements.txt`](requirements.txt).

---

## Architecture

VAULT follows Clean Architecture with dependencies directed inward.

```text
Presentation  ->  Application  ->  Domain
      |               |
      +------ Infrastructure ------+
```

| Layer | Responsibility |
|---|---|
| `domain/` | Entities, business rules, ports, and vendor policy |
| `application/` | Commands and queries coordinating domain ports |
| `infrastructure/` | Django models, PostgreSQL, SSH, SNMP, syslog, FreeRADIUS, and files |
| `presentation/` | Views, templates, API endpoints, JavaScript, CSS, and assets |
| `config/` | Settings and dependency composition |
| `core/` | Shared API, middleware, cryptography, health, and system utilities |

Architecture diagrams and detailed guides:

- [System architecture](docs/architecture/diagrams/system-architecture.svg)
- [Database schema](docs/architecture/diagrams/database-er.svg)
- [Clean Architecture](docs/architecture/diagrams/clean-architecture.svg)
- [Backup flow](docs/architecture/diagrams/backup-now-flow.svg)
- [Architecture guide](docs/architecture/ARCHITECTURE.md)
- [File guide](docs/architecture/FILE_GUIDE.md)

Run the architecture check:

```bash
python manage.py check_architecture
```

---

## Technology stack

| Area | Technology |
|---|---|
| Application | Python 3.10+, Django 5.2 |
| Database | PostgreSQL |
| SSH | Netmiko and Paramiko |
| SNMP | In-process pure-Python SNMPv2c codec |
| Authentication | Django sessions, role-based server-side authorization |
| RADIUS | FreeRADIUS SQL module |
| Reporting | ReportLab PDF and CSV |
| Frontend | HTML, CSS, vanilla JavaScript, and SVG |
| Production web | nginx, Waitress, WhiteNoise |
| Operations | systemd, fping, ufw, fail2ban |

---

## Roles

| Role | Permissions |
|---|---|
| **Viewer** | View inventory, backups, reports, jobs, and logs; no configuration changes |
| **Operator** | Viewer permissions plus device edits and backup operations; sensitive saved credentials remain restricted |
| **Administrator** | Full administration, RADIUS/AAA, users, settings, deletion, and raw authorized configuration access |

Authorization is enforced server-side on every page and API operation.

---

## Security

VAULT includes:

- HTTPS, secure cookies, HSTS, CSRF protection, CSP, and clickjacking protection
- Password hashing and configurable idle sign-out
- Sign-in lockout and Fail2ban integration
- Viewer / Operator / Administrator server-side authorization
- Fernet encryption for stored device and SNMP credentials
- Secret masking in saved configurations, diffs, downloads, reports, and search
- Read-only SSH command policies and pinned SSH host keys
- Read-only SNMP operations and destination network boundaries
- NAS-only RADIUS firewall rules
- TCP-preferred syslog with sender, rate, and connection limits
- Audit trails, authentication audit, and session logging

The UDP syslog transport can be spoofed because IP source addresses are not cryptographically authenticated.
Prefer TCP and apply anti-spoofing controls at the network edge where UDP-only devices are unavoidable.

Read:

- [Security policy](SECURITY.md)
- [Security audit report](docs/security/AUDIT_REPORT.md)
- [Deployment guide](docs/operations/DEPLOY.md)

---

## Configuration

Server settings are stored in `/opt/vault/.env`. Start from [`.env.example`](.env.example).

Important settings include:

| Setting | Purpose |
|---|---|
| `DJANGO_ALLOWED_HOSTS` | Hostnames and IP addresses accepted by Django |
| `DBMS_DB_*` | VAULT application PostgreSQL connection |
| `RADIUS_DB_*` | Shared RADIUS PostgreSQL connection |
| `DBMS_MAX_WORKERS` | Maximum parallel SSH backup sessions |
| `DBMS_SESSION_MINUTES` | Idle sign-out interval |
| `DBMS_PING_SECONDS` | Reachability polling interval |
| `DBMS_SNMP_WORKERS` | Parallel SNMP polling workers |
| `DBMS_ALLOWED_NETWORKS` | SSH, ping, and SNMP destination restrictions |
| `SYSLOG_PORT` | TCP/UDP syslog receiver port |
| `DBMS_SYSLOG_UDP` | Enable or disable UDP syslog |
| `DBMS_FORCE_HTTPS` | Redirect HTTP traffic to HTTPS |

After changing `.env`, restart the application:

```bash
sudo systemctl restart vault
```

Restart the syslog service too when changing syslog settings:

```bash
sudo systemctl restart vault-syslog
```

---

## Updating

```bash
cd ~/BdREN-VAULT
git pull
sudo bash deploy/install.sh
```

Do not update by editing files inside `/opt/vault`. Updates keep `/opt/vault/.env`, `/opt/vault/data`,
and both databases, run migrations, and restart services.

The installer keeps a previous-version archive and restores it automatically if an update fails.
After an update, reload the browser once with **Ctrl+F5**.

---

## Operations

| Task | Command |
|---|---|
| Check core services | `systemctl status vault vault-syslog freeradius nginx --no-pager` |
| Application log | `sudo journalctl -u vault -n 100 --no-pager` |
| Syslog log | `sudo journalctl -u vault-syslog -n 100 --no-pager` |
| Health check | `curl -k https://127.0.0.1/healthz` |
| Check RADIUS configuration | `sudo freeradius -XC` |
| Check RADIUS service capacity | `sudo bash /opt/vault/deploy/radius/check_capacity.sh` |

Create and copy a disaster-recovery backup:

```bash
sudo bash /opt/vault/deploy/maintenance/backup_vault.sh
```

Use `--with-configs` to include saved configuration files. Store `/var/backups/vault-dr/` off the server,
and keep `/opt/vault/data/secret.key` secure. Without the secret key, stored device passwords cannot be
recovered.

More information:

- [Troubleshooting](docs/operations/TROUBLESHOOTING.md)
- [Deployment and operations](docs/operations/DEPLOY.md)
- [Git installation](docs/operations/GIT-INSTALL.md)
- [Backup reliability](docs/architecture/BACKUP_RELIABILITY.md)
- [Deploy scripts](deploy/README.md)

---

## Project structure

```text
VAULT/
├── domain/             Business rules and domain interfaces
├── application/        Use cases and application workflows
├── infrastructure/     Database, SSH, SNMP, syslog, RADIUS, files
├── presentation/       Django views, templates, CSS, JavaScript
├── core/               Shared framework and system utilities
├── config/             Django settings and dependency composition
├── tests/              Unit, integration, architecture, and browser tests
├── deploy/             Installer, systemd, nginx, RADIUS, and maintenance scripts
├── docs/               Guides, diagrams, reports, and presentations
├── .env.example        Environment configuration template
├── docker-compose.yml  Local development environment
├── manage.py           Django management entry point
└── requirements.txt    Pinned Python dependencies
```

---

## Testing

Run the primary unit and architecture checks:

```bash
python -m unittest discover -s tests/unit -t .
python manage.py check_architecture
```

Run Django system checks:

```bash
python manage.py check
```

Browser and E2E dependencies are documented in [`requirements-e2e.txt`](requirements-e2e.txt).

---

## Documentation

| Document | Purpose |
|---|---|
| [Setup and install guide PDF](docs/operations/VAULT-Setup-and-Install-Guide.pdf) | Step-by-step installation |
| [Bangla quick start](docs/bn/QUICKSTART.md) | Installation and first backup in Bangla |
| [Deployment guide](docs/operations/DEPLOY.md) | Server setup, updates, domain, and recovery |
| [Troubleshooting](docs/operations/TROUBLESHOOTING.md) | Diagnostics and common fixes |
| [Architecture guide](docs/architecture/ARCHITECTURE.md) | System design and Clean Architecture |
| [Security policy](SECURITY.md) | Reporting and security model |
| [Contributing](CONTRIBUTING.md) | Development and contribution workflow |
| [Code of conduct](CODE_OF_CONDUCT.md) | Community standards |

---

## License

BdREN VAULT is released under the [MIT License](LICENSE).

The MIT License applies to the software code. The following assets remain subject to their respective ownership
and licenses:

- **BdREN name and logo:** Bangladesh Research and Education Network
- **Vendor logos:** Cisco, Huawei, Juniper, MikroTik, Fortinet, and other trademark owners
- **Inter font:** SIL Open Font License 1.1

---

## Contributing

Contributions are welcome. Please read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request.
For security vulnerabilities, use [`SECURITY.md`](SECURITY.md) and do not publish an exploitable report as a
public issue.

---

<div align="center">

**[Download VAULT](https://github.com/ahsanulhaqueromman/VAULT/releases)** -
**[Report an issue](https://github.com/ahsanulhaqueromman/VAULT/issues)** -
**[Read the documentation](docs/README.md)**

<sub>Network automation | Configuration backup | NCM | SNMP | DCIM | RADIUS | AAA | FreeRADIUS | Django | PostgreSQL</sub>

</div>
