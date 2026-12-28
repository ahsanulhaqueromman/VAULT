# Security review — BdREN VAULT

Code and configuration review of the whole application (portal, RADIUS / AAA, Session Log, backups, server
scripts), done as an attacker, a network engineer and a system analyst would look at it. It replaces the
earlier report, which described an older code layout.

**Scope:** the source in this repository and the server scripts in `deploy/`. **Not covered:** the running
server itself (OS patches, open ports, SSH settings) and a live penetration test.

## Result

| Level | Open | Fixed in this review |
|---|---|---|
| Critical | 0 | 0 |
| High | 0 | 0 |
| Medium | 1 (S2, needed by MikroTik) + the UDP-only part of S1 | S1 (TCP part) |
| Low | 7 | S4, S5, S8 |
| Bugs | 0 | B1, B2, B3 |

No way was found to use the portal without signing in, to raise a role, to run commands on the server or
on the devices, to read another folder's files, or to inject SQL, shell commands or script into pages.

## What protects the system

| Area | Protection |
|---|---|
| Access | Every page and `/api/` call checks the role on the server (`core/api.py`); Django admin is off; first-time setup only from the server itself |
| Sign-in | Hashed passwords (12+ characters), same response time for known and unknown names, address block after 4 wrong passwords, per-username limits, nginx rate limit, fail2ban, idle and 24-hour absolute sign-out |
| Injection | Parameterised SQL; subprocesses without a shell; host names checked before ping; path checks on every backup file; escaped output and a strict Content Security Policy; CSV exports neutralise formulas |
| Devices | Only read-only commands from an allow-list; addresses resolved once and vetted (no DNS rebinding); per-device pinned SSH host keys; operators cannot send saved passwords to another address |
| Secrets | Device passwords encrypted with Fernet, key outside the database and Git; RADIUS passwords never stored in clear text |
| Server | nginx TLS 1.2 / 1.3 with modern ciphers, overwrites `X-Forwarded-For`; sudo allows only `systemctl restart freeradius`; RADIUS and syslog ports open only for NAS Clients |

## Findings

### Fixed

| # | Level | Finding | Fix |
|---|---|---|---|
| S1 | Medium | Session Log over UDP: a forged sender address could write false entries | The receiver also takes TCP (RFC 6587). A device that sent over TCP has its UDP refused; `DBMS_SYSLOG_UDP=0` closes UDP. Managed firewall follows the configured and verified transport(s) for NAS Clients; review unrelated rules. TCP by itself is not authenticated or encrypted. Cisco Device Setup uses TCP |
| S4 | Low | Behind nginx without `DBMS_BEHIND_PROXY=1` everyone looked like 127.0.0.1, so one person's mistakes locked everybody out | The real visitor address is taken from the local nginx in every case; 127.0.0.1 itself is never blocked as an address |
| S5 | Low | HSTS and secure cookies needed a separate setting | `DBMS_FORCE_HTTPS=1` turns them on too |
| S8 | Low | One office behind one NAT address: one person's 4 wrong passwords blocked colleagues | A browser that signed in as a user before (signed cookie, 180 days) is not stopped by the address block |
| B1 | Bug | Summary PDF answered HTTP 500 when the RADIUS database was down | The PDF is built; the RADIUS part says the database is not reachable |
| B2 | Bug | Deleting a NAS wrote the audit line before the delete | Written only after the delete worked |
| B3 | Bug | `%` and `_` in Authentication Audit search acted as wildcards | Matched literally |

### Open

| # | Level | Finding | Why it stays / what to do |
|---|---|---|---|
| S1 (UDP part) | Medium | Devices that can send syslog over UDP only (for example MikroTik) can still be imitated | Network edge: anti-spoofing ACL and uRPF, so packets with internal device addresses cannot enter from outside |
| S2 | Medium | RADIUS keeps an unsalted NT hash (MD4) next to the SHA-512-crypt (`Crypt-Password`) | MikroTik logs in with MS-CHAP, which needs it. Keep the `radius` database local and its backups encrypted; use long passwords (minimum 8, longer for administrators) |
| S3 | Low | NAS shared secrets are stored readable | FreeRADIUS needs them. Viewing one is administrator-only and recorded |
| S6 | Low | SSH host key of a new device is trusted on the first backup | Take the first backup over a trusted path; a changed key later is refused |
| S7 | Low | Syslog over TCP is not encrypted | Send device logs over the management network; `hidekeys` keeps passwords out of Cisco logs |
| S9 | Low | `X-Forwarded-For` is believed from 127.0.0.1 | Only a program on the server itself can use it; run no unknown services there |
| S10 | Low | paramiko 4.0.0 accepts SHA-1 RSA signatures (GHSA-r374-rxx8-8654 / PYSEC-2026-2858) | Held on purpose: paramiko 5 removed the SHA-1 key exchanges and `ssh-rsa` host keys, so old Cisco / Huawei devices could no longer be backed up. Host keys are pinned per device and backups run over the management network. pip-audit skips both identifiers of this one advisory (`.github/workflows/security.yml`); move to paramiko 5 once no device needs SHA-1 |
| S11 | Low | On Python 3.10 (Ubuntu 22.04) only Pillow 12.x installs, which has published image-parsing advisories fixed in Pillow 13 (Python 3.11+) | VAULT gives Pillow only its own logo (`summary_report.py`), never an uploaded or downloaded image. Python 3.11+ servers get Pillow 13. To close it: run VAULT on Python 3.11 or newer (Ubuntu 24.04, Debian 12) |
| S12 | Low | Pillow 13.0.0 can crash in `ImageMath` integer division/modulo for specific crafted images (CVE-2026-137940) | VAULT does not use `ImageMath`; ReportLab embeds only its own static logo. No patched Pillow release is available yet. pip-audit skips this CVE only until Pillow fixes it (`.github/workflows/security.yml`). |

## Checks for the server

```bash
sudo ss -tulnp                       # only 22, 80, 443, 1812/1813, 514 should face the network
sudo ufw status numbered             # 1812/1813 and 514 only from NAS Clients
grep -E 'DBMS_(FORCE_HTTPS|BEHIND_PROXY)' /opt/vault/.env      # both 1 behind nginx with HTTPS
sudo -u postgres psql -c "SHOW listen_addresses"                # localhost
```

To report a security problem, see [SECURITY.md](../../SECURITY.md).
