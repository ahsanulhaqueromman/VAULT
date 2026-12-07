# VAULT product audit, December 2026 (follow-up)

**Date:** 2026-12-07 · **Branch audited:** `main` at `dae14f0` (after PR #26 audit-fixes, PR #27 UI redesign and
PR #28 report range) · **Fixes on:** branch `product-audit`

This is a follow-up to [VAULT_AUDIT_REPORT.md](VAULT_AUDIT_REPORT.md) (findings A1 to A14, I1 to I6) and
[docs/security/AUDIT_REPORT.md](../security/AUDIT_REPORT.md) (S1 to S11). Those findings were re-checked, not
repeated. New findings are numbered P1, P2, ….

**Method.** I read the source (not only the README): `core/` (API decorator, middleware, page roles), `config/settings`,
every `@api` view in `presentation/*/views.py`, the device, accounts, RADIUS and monitoring use cases, the
RADIUS write paths (`infrastructure/radius/services.py`), the syslog receiver, the dashboard JavaScript that
renders device-supplied text, `deploy/` (nginx, systemd, ufw, FreeRADIUS policy, DR backup script) and the CSS
design tokens. Then I ran VAULT against a private PostgreSQL 19 cluster in a temporary folder (not the
production server) with 60 made-up devices on 198.51.100.0/24 (TEST-NET-2, not routable), the ping monitor
off and `DBMS_ALLOWED_NETWORKS=198.51.100.0/24`, and checked every screen in the built-in browser.

**Not done.** No penetration test. No contact with real devices, real FreeRADIUS or the production server. The
e2e Playwright suite (`tests/e2e`) was not run (CI runs it). Only the administrator role was checked in the
browser this time; viewer / operator page access was checked in the code (`core/views.py _render_page`,
`core/pages.py`).

## 1. Summary

| Severity | New | Fixed on `product-audit` | Open |
|---|---|---|---|
| Critical / High | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 |
| Low | 1 (P1) | 1 | 0 |
| UI / accessibility | 2 (P2, P3) | 2 | 0 |

The earlier fixes hold: I found no way to use the API without signing in, to act above one's role, or to get a
saved device password to a host of an Operator's choosing (`domain/devices/rules.py:70 check_saved_login`, `:77
check_move`). The codebase is already hardened; what was left were small gaps.

## 2. Findings

### P1: Any Viewer could make the server ping the whole inventory on every request. Low. **Fixed**

- **File:** `presentation/monitoring/views.py:20` (`ping_all`, `@api(GET="viewer")`) →
  `application/monitoring/use_cases.py:32` → `infrastructure/monitoring/services.py:153 ping_devices`.
- **Evidence:** `?ids=` was parsed into a set with no upper bound. `GET /api/ping?ids=1,2,…,20000` started an
  ICMP sweep of every listed device at once, on demand, outside the monitor's interval. The Ping column
  (`devices.js:145`) only ever asks for the rows on screen (at most 100).
- **Impact:** a signed-in Viewer (lowest role) could loop that request: ICMP load on the management network and
  ping worker threads busy in the single web process. nginx's `vault_api` limit (120/min) still allows that.
- **Fix:** `domain/monitoring/rules.py PING_IDS_MAX = 200`; the use case answers 400 "Ping at most 200 devices at a
  time" above it. Checked in the browser: 201 ids → 400; 2 ids → 200 with results.
- **Test:** `tests/unit/monitoring/test_dashboard.py test_ping_refuses_more_ids_than_a_page_needs`.

### P2: No page had an `<h1>`. Accessibility. **Fixed**

- **File:** `presentation/templates/components/_page_heading.html:2`, `presentation/templates/devices/detail.html:6`.
- **Evidence:** the browser check counted `document.querySelectorAll("h1").length === 0` on all 13 screens. The page
  title was an `<h2>`, so screen-reader users had no top-level heading to jump to (WCAG 2.4.6 / 1.3.1 practice).
- **Fix:** the shared heading component and the device page title are now `<h1>`; `app.css` styles `.title h1`
  exactly as `.title h2` was, so nothing moves on screen (checked: 20 px on a phone, 22 px on desktop).
  `app.css ?v=1303 → 1304`.

### P3: Dashboard quick actions were cut off on phones. UI. **Fixed**

- **File:** `presentation/static/css/app.css:1680` (`@media (max-width:760px)`).
- **Evidence:** at 375 px, "Back up devices" and "Search configurations" showed as "Back up devi…" / "Search
  confi…" (`white-space:nowrap` + ellipsis, measured with `scrollWidth > clientWidth`).
- **Fix:** on narrow screens the label may wrap to two lines. Checked again: no label is cut.

## 3. Re-checked, no change needed

| Area | Result (evidence) |
|---|---|
| API access control | All `@api` views list a role per method; pages check `page.role` (`core/views.py:19`). RADIUS, Session Log, User Management and Settings are admin-only. |
| Credential exfiltration by Operators | Saved logins only for admins; moving a device needs the password again (`domain/devices/rules.py:70,77`). |
| Login | Unknown users take as long as known ones (`infrastructure/accounts/adapters.py:21 _DUMMY_HASH`); lockout checked and counted in one step; `_safe_next` blocks open redirects; setup only from loopback without proxy headers. |
| Sessions / CSRF / headers | 15-min idle, 24-h absolute, HttpOnly, SameSite=Lax, strict CSP `script-src 'self'`, `frame-ancestors 'none'`, no-store. `check --deploy` clean with HTTPS settings. |
| XSS from device syslog | Hardware-alarm text and break-glass usernames go through `esc()` in `devRow` (`dashboard.js:67`). |
| RADIUS Deactivate | `Auth-Type := Reject` row is not removed by a password change (`_set_password` deletes only password attributes), so a deactivated user stays deactivated. |
| FreeRADIUS SQL policy | `dbms_device_limit` uses `%{User-Name}` inside `%{sql:…}`, which rlm_sql escapes. |
| Syslog receiver | Only NAS Clients accepted; UDP copies of TCP senders refused; 200 msg/s per device; 8 KB datagrams; 20,000 pending max. UDP spoofing stays S1 (network edge). |
| Deployment | nginx overwrites `X-Forwarded-For`, TLS 1.2/1.3 only, login rate limit; ufw opens RADIUS and syslog only for NAS Clients; systemd `ProtectSystem=full`, `PrivateTmp`. |
| DR backup | `backup_vault.sh` saves both databases, `secret.key`, `session.key` and `data/hostkeys/` (same folder the SSH client uses, `ssh_client.py:367`); optional GPG. |
| Dependencies | `pip-audit -r requirements.txt` (pip-audit in a throw-away venv, Python 3.13): **No known vulnerabilities found**. S11 (Pillow 12 on Python 3.10) still applies to Ubuntu 22.04 servers. |

## 4. UI / UX

The design system from PR #27 (tokens in `app.css :root`, `light-dark()` colours, one spacing / type / radius
scale, shared sidebar, tables, dialogs, toasts) is already applied to every screen, so I did not redo it. The
browser check (every screen at 1014 px light and 375 px dark, built-in browser, Chromium):

- no horizontal page overflow on any screen at either width;
- every visible input, select and textarea has a label; every visible button and link has a name;
- no duplicate ids; no images without `alt`;
- loading skeletons and empty states show (Dashboard, device page "No backup folders yet");
- only defects found: P2 and P3 above.

Remaining hard-coded colours in `app.css` are vendor brand colours and the always-dark side menu, both intended.

## 5. Network engineering assessment

- **SNMP PSU / fan / temperature:** VAULT had SNMP power-supply polling and removed it on purpose
  (`infrastructure/monitoring/migrations/0003_remove_power_monitoring.py`, which also deletes the stored
  communities). Hardware state now comes from device syslog (`domain/commandlog/hardware_alarms.py`: power
  supply, fan, temperature, CPU) as Hardware alarms with ring / silence / dismiss. I did **not** add SNMP back:
  it would need a new dependency (pysnmp), SNMP credentials on every device and a verified MIB per vendor, and no
  device was available to verify any of that. If you want it, it is a decision for you first.
- **Health history:** ICMP reachability and round-trip time history exist (Dashboard uptime chart, Response time
  card). CPU / memory trends would need SNMP or streaming telemetry (same decision as above).
- **Config change alerts:** exist (backup on change from syslog, "Changes to review", change reports, diff).
- **Topology / incident management:** not present. Topology needs LLDP/CDP neighbour data, which VAULT could read
  read-only from the saved configurations only partially; a separate project. Incident workflow (assign, notes,
  close) on top of Hardware alarms and failed backups is the most useful next feature.

## 6. Feature recommendations (not implemented)

1. A10: page the Authentication Audit list on the server (still open from the earlier audit).
2. A13 / A14: waitress threads and O(1) session revocation (still open).
3. Incident view: one list of open Hardware alarms, offline devices and failed backups with owner and notes.
4. Optional SNMP read-only health (after the decision in section 5).

## 7. Files changed on `product-audit`

```
application/monitoring/use_cases.py                   ping(): at most PING_IDS_MAX ids (P1)
domain/monitoring/rules.py                            PING_IDS_MAX = 200 (P1)
tests/unit/monitoring/test_dashboard.py               1 new test (P1)
presentation/templates/components/_page_heading.html  page title is <h1> (P2)
presentation/templates/devices/detail.html            device title is <h1> (P2)
presentation/static/css/app.css                       .title h1, .dp-head h1 (P2); quick-action labels wrap on phones (P3)
presentation/templates/base.html                      app.css ?v=1304
docs/audit/PRODUCT_AUDIT_2026-12.md                   this report
```

No schema change (`makemigrations --check`: no changes), no new dependency, no JavaScript change.

## 8. Tests run (real results, this branch)

| Check | Result |
|---|---|
| `python -m unittest discover -s tests/unit` | **281 passed** (280 on `main` + 1 new) |
| `python manage.py check` | no issues |
| `python manage.py check --deploy` (`DBMS_FORCE_HTTPS=1`, `DBMS_BEHIND_PROXY=1`, random `DJANGO_SECRET_KEY`) | no issues (2 silenced, documented HSTS choice) |
| `python manage.py check_architecture` | Architecture OK |
| `python manage.py makemigrations --check --dry-run` | No changes detected |
| `node --check` on all 22 JS files | OK |
| `pip-audit -r requirements.txt` | No known vulnerabilities found |
| Browser: 13 screens + device page, 1014 px light and 375 px dark, local PostgreSQL, fake devices | P2 and P3 found and fixed; P1 checked with real requests |

## 9. Deployment

Ordinary update, nothing by hand: pull, `sudo systemctl restart vault`. No migration, no nginx change.

## 10. Remaining risks

S1 (UDP syslog spoofing), S2 (NT hash for MS-CHAP), S3 (NAS secrets readable by FreeRADIUS), S6 (trust on first
SSH key), S7 (unencrypted syslog TCP), S9, S11 and A10, A13, A14 as documented. Viewer and operator screens were
not opened in the browser this time.
