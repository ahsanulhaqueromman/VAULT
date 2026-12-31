# Security

## Reporting a problem

Please do **not** open a public GitHub issue for a security problem. Report it privately instead: on GitHub,
open the repository's **Security** tab → **Report a vulnerability** (or contact the maintainer directly), with:

- what you found and where (page, API path or script)
- how to reproduce it
- the version you tested (the commit shown by `git log -1`)

You will get an answer as soon as possible. Fixes ship through the normal update:

```bash
cd ~/BdREN-VAULT && git pull && sudo bash deploy/install.sh
```

## What is protected, and how

| Area | Protection |
|---|---|
| Transport | HTTPS through nginx. `DBMS_FORCE_HTTPS=1` (set by the installer with HTTPS) redirects to HTTPS and also turns on secure cookies and HSTS |
| Browser | Strict Content Security Policy (scripts from the site only, no CDN), no-sniff, same-origin referrer, clickjacking protection, CSRF tokens on every form |
| Portal passwords | Hashed by Django, at least 12 characters |
| Sign-in lockout | 4 wrong passwords from one address block that address for 5 minutes (any username). 5 per address and username, and 15 per username from anywhere, also lock. The server itself (loopback) is never blocked |
| Shared office address | A browser that signed in as that user before (signed `vault_known` cookie, 180 days) is not stopped by a block of the whole address, so one person guessing behind a NAT does not lock out colleagues; the per-username limits still apply |
| Real visitor address | Taken from nginx, which overwrites `X-Forwarded-For`; a visitor cannot fake it with a header. Used by the lockout and every audit record |
| Brute force | nginx rate limit on `/login`; fail2ban bans addresses that keep failing |
| Sessions | Idle sign-out after 15 minutes (`DBMS_SESSION_MINUTES`); the session ends when the browser closes |
| Authorisation | Viewer / Operator / Administrator, checked on the server for every page and API call. RADIUS / AAA, user management and reusing saved device logins are administrator-only; an Operator who changes a device's address or SSH port must type its password again |
| Device passwords | Encrypted with Fernet; the key is `data/secret.key` on the server only. Never sent to a browser unless `DBMS_REVEAL_PASSWORDS=1` |
| Device access | Backups use read-only commands. SSH host keys are remembered and a changed key is refused. SSH, SNMP and ping follow Device Inventory by default. Only administrators can add or change destinations in this mode. Set explicit management CIDRs in `DBMS_ALLOWED_NETWORKS` for network boundaries independent of inventory changes. |
| Saved configurations | SHA-256 checksum per version; files owned by the `vault` service user. Passwords, SNMP communities and RADIUS / TACACS+ / IKE keys are hidden from non-administrators in views, comparisons, downloads and reports |
| RADIUS user passwords | At least 8 characters. Never stored in clear text: SHA-512-crypt (`Crypt-Password`, 5000 rounds) for PAP and the NT hash (`NT-Password`) for MS-CHAPv2, which MikroTik needs. CHAP is not supported |
| RADIUS shared secrets | 24 random characters when generated, at least 12 when typed; hidden until **Show** or **Copy**, and revealing one is logged |
| RADIUS service | UDP 1812 / 1813 open only to NAS Clients; the firewall is changed by a root-owned script that takes no arguments, so the website cannot choose a rule |
| RADIUS protocol | BlastRADIUS (CVE-2024-3596) protection set by the installer (`require_message_authenticator`, `limit_proxy_state`) |
| RADIUS login records | Typed passwords are never stored: the installer makes FreeRADIUS write an empty `radpostauth.pass` and clears old ones. Rejected logins are kept for 24 hours |
| Session Log (syslog) | TCP and UDP 514 open only to NAS Clients; neither plain transport authenticates the sender. Recent TCP activity suppresses UDP copies; `DBMS_SYSLOG_UDP=0` closes UDP. By default 2,000 messages/s and 4 TCP connections per device, 4,000 connections total; bounded global storm protection and private redacted durable spool. Review [capacity and spool protection](docs/operations/SYSLOG_DURABILITY.md). |
| Audit | Every portal sign-in, every change and every device login is recorded with time, user and source address; a failed change is not recorded as done |
| Secrets in Git | `.env`, `data/` and `*.key` are git-ignored; the installer creates them on the server (`.env` mode 600) |
| Server | Runs as the unprivileged `vault` user; the syslog receiver gets only the right to use port 514; unattended security updates |

## Known limitations

The current review, with every finding and its status, is in
[docs/security/AUDIT_REPORT.md](docs/security/AUDIT_REPORT.md). No critical or high finding is open. Plan around these:

| Limitation | What to do |
|---|---|
| Devices that can send syslog only over UDP can be imitated with a forged sender address | Send over TCP where the device can; block forged internal addresses at the network edge (anti-spoofing ACL / uRPF) |
| Syslog is not encrypted (no TLS) | Keep device management on a management network or VPN |
| The NT hash for MikroTik is unsalted | Keep the `radius` database and its backups private |
| RADIUS shared secrets must be readable by FreeRADIUS | Protect the `radius` database and its backups |
| SSH host keys are trusted on the first backup | Take the first backup of a new device over a trusted path |
| The installer's certificate is self-signed | Use `deploy/maintenance/set-domain.sh` or your own certificate authority |
| One server is one point of failure | Keep a local administrator account on every device |
| A read-write level on a device can delete configuration | Rely on the Session Log and the saved versions |

## Operator checklist

- [ ] Use a domain name with a real certificate (`deploy/maintenance/set-domain.sh`) instead of the self-signed one
- [ ] Keep the portal, RADIUS and syslog on a management network or VPN
- [ ] Give the backup account on each device permission to **view** the configuration only, never to change it
- [ ] Keep one local administrator account on every device in case RADIUS is unreachable
- [ ] Set devices to send syslog over TCP where they can (Device Setup has the commands)
- [ ] Limit SSH / Telnet on the devices to management addresses with an ACL
- [ ] Run `deploy/maintenance/backup_vault.sh` nightly and copy `/var/backups/vault-dr/` off the server
- [ ] Keep `data/secret.key` in a safe place outside the server; without it saved device passwords cannot be recovered
- [ ] Remove portal accounts of people who leave, and review the Authentication Audit regularly
- [ ] Update regularly from your clone: `git pull` then `sudo bash deploy/install.sh` (never inside `/opt/vault`)
