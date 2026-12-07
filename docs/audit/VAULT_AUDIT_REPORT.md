# VAULT audit report: code, security, bugs, UI/UX and infrastructure

**Date:** 2026-12-07 · **Branch audited:** `main` at `9bbb674` (fixes on branch `audit-fixes`)
**Method:** the source was read (not only the README) in `domain/`, `application/`, `infrastructure/`,
`presentation/` (views, templates, `static/js`, `static/css`), `core/`, `config/`, `deploy/`,
`.github/workflows/` and `tests/`. The unit tests, the architecture check and Django's system checks were run.
The important findings were reproduced with the real functions.
**Not done:** no testing against production servers, real network devices or a running FreeRADIUS (none were
available, and none were used). No live penetration test. Where a finding depends on how a device behaves,
the report says so.

This report extends `docs/security/AUDIT_REPORT.md` and does not replace it. Its open items (S1 UDP part,
S2, S3, S6, S7, S9, S11) are still valid and are not repeated below.

## Summary

| Severity | Found | Fixed on this branch | Open (documented) |
|---|---|---|---|
| Critical | 0 | 0 | 0 |
| High | 0 | 0 | 0 |
| Medium | 4 | 4 (A1, A2, A3, A4) | 0 |
| Low | 9 | 6 (A5, A6, A7, A8, A11, A12) | 3 (A10, A13, A14) |
| Informational | 7 (I1 to I6, plus A9 after measuring) | n/a | n/a |

There is no way to use the portal without signing in, to raise a role, to inject SQL or shell commands, or to
read files outside the backup folder. The codebase was already hardened (earlier security reviews are in
`docs/security/`). What remained were gaps in defence in depth, information exposure to lower roles, and
scalability limits for the 20,000-device / 30,000-user target.

### Test results (real runs, this branch)

| Check | Command | Result |
|---|---|---|
| Unit tests (before the fixes, `main`) | `python -m unittest discover -s tests/unit` | **251 passed** |
| Unit tests (after the first round of fixes) | `python -m unittest discover -s tests/unit` | **258 passed** (7 new) |
| Unit tests (after the second round, A11 and A12) | `python -m unittest discover -s tests/unit -t .` | **265 passed** (14 new in total) |
| Unit tests (after the third round, A8) | `python -m unittest discover -s tests/unit` | **273 passed** (22 new in total) |
| Browser check of A8 | local PostgreSQL 16 on 127.0.0.1, 20,000 fake devices, built-in browser | see A8 below; no console errors |
| Clean Architecture | `python manage.py check_architecture` | `Architecture OK: every dependency points inwards.` |
| Django system check | `python manage.py check` | `System check identified no issues (0 silenced).` |
| Django deployment check | `python manage.py check --deploy` with `DBMS_FORCE_HTTPS=1`, `DBMS_BEHIND_PROXY=1` | `no issues (2 silenced)`. The two silenced checks are the documented HSTS-subdomains / preload choice |
| pyflakes on changed files | `python -m pyflakes <changed files>` | no warnings |

The management commands were run with placeholder database settings (`DBMS_DB_PASSWORD=dummy`, a temporary
`DBMS_DATA`): these checks do not connect to PostgreSQL. The browser smoke tests (`tests/e2e`) need PostgreSQL
and Playwright, which the development PC does not have, so they were not run. CI runs them on every PR
(`.github/workflows/browser-smoke.yml`).

---

## Findings

### A1: MikroTik command guard accepts action verbs before `print` / `export`. Medium. **Fixed**

- **File:** `domain/devices/command_policy.py:9` (`SAFE_START`); fix at `:25`.
- **Evidence:** the allow-list accepts `"/<menu path> print|export"` with any words in the path. Before the fix:
  ```
  command_problem('/user remove admin print')          -> ''   (accepted)
  command_problem('/system reset-configuration print') -> ''
  command_problem('/ip service disable www print')     -> ''
  command_problem('/interface disable ether1 print')   -> ''
  command_problem('/system script run s1 export')      -> ''
  command_problem('/export file=x')                    -> ''   (writes a file on the router)
  ```
  An **Operator** can set a device's custom command (`POST/PUT /api/devices`), and the backup engine sends it
  over SSH. The guard is the only thing between that field and the device CLI.
- **Impact:** an Operator could get a state-changing RouterOS command past the read-only guard. It was not possible to check
  how RouterOS parses a trailing `print` after an action, because no device was available. Even if RouterOS
  rejects the line, the guard does not enforce what it promises ("only READ the configuration").
  `export file=` really does write to the router's flash.
- **Fix:** the words before `print` / `export` must be menu names, never a RouterOS action (`add`, `remove`,
  `set`, `disable`, `run`, `reset-configuration`, …), and `file=` / `to-file=` is refused for every command.
  All built-in vendor commands and ordinary read-only paths (`/export terse`, `/ip address print`,
  `/ip firewall filter export`) still pass.
- **Note for operators:** a device that already has such a custom command now fails its backup with "Command
  blocked by safety guard". That is intended.
- **Tests:** `tests/unit/devices/test_command_policy.py` `test_mikrotik_menu_paths_may_not_hide_an_action` and
  `test_mikrotik_read_only_paths_still_allowed`.

### A2: Viewers could read RADIUS usernames in the summary PDF. Medium. **Fixed**

- **File:** `presentation/backups/views.py:241`, `infrastructure/backups/summary_report.py:70,192`,
  `application/backups/use_cases.py` `summary_pdf`.
- **Evidence:** `GET /api/reports/summary.pdf` is `@api(GET="viewer")`. The PDF lists up to 100 names of RADIUS
  users who logged in to network devices ("Users who logged in"). Every RADIUS page and API is
  `role="admin"` (`core/pages.py`, `presentation/radius/views.py`).
- **Impact:** a Viewer learns which accounts have AAA access to the network: a ready target list for password
  guessing against the devices. It also breaks the role model the rest of the app enforces.
- **Fix:** the use case takes `show_users`. The view passes `request.user.has_role("admin")`, so non-admins
  still see the counts but not the names. The names are also XML-escaped before they reach reportlab's
  `Paragraph` mini-markup, so a strange name cannot break the PDF.
- **Tests:** `tests/unit/backups/test_backup_use_cases.py`
  `test_summary_pdf_hides_radius_user_names_unless_asked`.

### A3: Download ZIPs were built entirely in RAM. Medium. **Fixed**

- **File:** `infrastructure/backups/repositories.py:523` (`zip_of`).
- **Evidence:** `zip_of` wrote into `io.BytesIO()`. It serves `GET /api/download-all` (newest file of every
  device) and `POST /api/backups/download` with `{"all": true}` (**every version** of the chosen devices). Both
  are open to Operators. With 20,000 devices × N versions, the whole archive sat in the waitress process's
  memory. Several downloads at once multiplied that, and the same process runs the backup scheduler.
- **Impact:** memory exhaustion of the single web/scheduler process (DoS by an authenticated Operator, or just
  by normal use at scale).
- **Fix:** `tempfile.SpooledTemporaryFile(max_size=32 MiB)`. Small archives stay in memory; big ones spill to a
  temporary file (`PrivateTmp=true` in the systemd unit), which `FileResponse` closes and so deletes. The
  response, the file names and the masking are unchanged.
- **Tests:** `tests/unit/backups/test_zip_spool.py`: same content in memory and on disk, with masking applied.

### A4: nginx answered 504 for long-running downloads and reports. Medium. **Fixed (template)**

- **File:** `deploy/nginx/nginx-dbms.conf:50`.
- **Evidence:** every `/api/` request had `proxy_read_timeout 120s`. The ZIP downloads, the summary PDF, the
  compliance CSV and config search build their whole answer before sending the first byte. Config search has
  its own 20 s budget; the others have none. At 20,000 devices they can take longer than 120 s.
- **Impact:** the user gets "504 Gateway Time-out" while the app keeps working (and holds a waitress thread).
- **Fix:** a regex `location` for exactly those endpoints with `proxy_read_timeout 600s`, the same rate limit and
  the same headers. `install.sh` writes this template for new installs. **Existing servers** keep their
  current `/etc/nginx/sites-available/dbms` until it is edited by hand (see the remediation plan).

### A5: SSH-failure probe connected to an unvetted address. Low. **Fixed**

- **File:** `infrastructure/backups/ssh_client.py:614` (`explain_failure`).
- **Evidence:** a backup connects only to the address `core/netguard.py` approved. But when the connection timed
  out, `explain_failure` called `probe_tcp(device.ip, …)`, which **resolves the hostname again** and connects
  to whatever it now points at: loopback, or an address outside `DBMS_ALLOWED_NETWORKS`.
- **Impact:** a small SSRF / port-probe oracle (open / refused / filtered goes into the log message an Operator
  can read) for anyone who controls the DNS of a device hostname. It also breaks the "DNS is resolved once and
  pinned" promise.
- **Fix:** the probe runs only against `resolve_allowed_host(device.ip)`. Otherwise the message says the
  address is not allowed.
- **Tests:** `tests/unit/backups/test_explain_failure.py`.

### A6: Session Log CSV did not neutralise formulas in every column. Low. **Fixed**

- **File:** `presentation/commandlog/views.py:134`.
- **Evidence:** the export escaped User, Device, Command and Result, but wrote Device IP, From (`source_ip`) and
  Type raw. Those come from parsed device syslog. The view also kept its own copy (`_safe`) of
  `core.utils.csv_safe`.
- **Fix:** every text column goes through the shared `core.utils.csv_safe`; the duplicate helper is removed.

### A7: Duplicate CSV-escaping helper. Low (tech debt). **Fixed together with A6**

### A8: Device Inventory API returns the whole inventory in one response. Low (scalability). Fixed

- **Files:** `domain/devices/rules.py` (`inventory_page`), `application/devices/use_cases.py`,
  `presentation/devices/views.py`, `infrastructure/devices/repositories.py` (`list_all`),
  `presentation/static/js/pages/devices.js`, `core/helpers.js` (`pagerBar`), `core/backup-jobs.js`.
- **Before:** every Device Inventory load and every 15-second refresh fetched all devices (7.4 MB of JSON for
  20,000 devices) and the browser filtered, sorted and paged them.
- **Fix:** `GET /api/devices?page=N` returns one page (`q`, `filter` = all/online/offline/failed, `sort`, `dir`,
  `size` = 10/50/100) plus the chip counts. Search, filter and sort rules are the ones `devices.js` used
  (failed first, then newest; blank names last), now in the domain layer with 8 unit tests. Without `page`
  the endpoint still returns the full list, so global search, Backups and Settings are unchanged. Retry
  failed asks for `filter=failed&ids_only=1`; Delete all shows the whole-inventory count. `list_all` now
  reads plain values instead of model objects (739 ms to 432 ms for 20,000 rows, same entities).
- **Measured** (development laptop, browser, PostgreSQL and app on one machine, 20,000 devices): full list 7.4 MB
  in 3.4 s; one page 4 kB in 1.3 s (about 0.5 s of it in the server). Checked in the browser: paging and
  rows per page, search (resets to page 1), Backup failed chip (1,872), name sort both ways, edit dialog,
  single delete (counts refresh, filter and page size kept), Delete all count, Retry failed id list (not
  started, to avoid SSH to real 10.x addresses), Backups and Dashboard pages. No console errors.
- **Left as is:** the server still loads the inventory once per request to sort it in Python (the IP sort
  is the numeric order from `list_by_ip`). Moving paging into SQL would need an IP sort key in the
  database; not worth it at 0.5 s.

### A9: Saved-login list decrypts every device password per request. Informational (measured). No change

- **File:** `application/devices/use_cases.py:102` (`credential_groups`).
- Admin-only. First estimated at "a few seconds", then measured: decrypting 20,000 Fernet tokens takes
  **0.4 s** on the development laptop (`cryptography` MultiFernet). The picker is opened rarely, and a cache of
  decrypted logins would add stale-data and secret-in-memory risk for little gain, so it stays as it is.

### A10: Authentication Audit sends up to 20,000 rows to the browser. Low (scalability). Open

- **File:** `application/radius/use_cases.py:124` (`limit=20000`).
- A busy AAA server can return 20,000 rows when the page is opened, searched or filtered. It is not polled
  (`presentation/static/js/core/start.js` loads it once), and the browser already pages the table
  (`paginate("radLogins")`). Moving the paging to the server would change how search, the result filter and
  the count work together, so it was left for a later pass.

### A11: Ping monitor ignores `DBMS_ALLOWED_NETWORKS`. Low. **Fixed**

- **File:** `infrastructure/monitoring/services.py:102,160`, and the retry pre-check in
  `infrastructure/scheduling/services.py:82`.
- `core/netguard.py` says SSH **and ping** go only to allowed networks. SSH does (`open_session`), but the
  inventory-wide ICMP sweep and the retry-queue ping use `device.ip` as stored. Literal special-use addresses
  are refused at input (`domain/devices/rules.py`), so the gap is limited to ICMP towards non-allowed but
  ordinary addresses.
- **Fix:** `core.netguard.may_ping()` uses the same rule as SSH. Without an allow-list nothing changes for
  ordinary addresses and host names (no DNS lookups added to the sweep); literal special-use addresses are
  refused. With `DBMS_ALLOWED_NETWORKS` set, the address must lie inside it. `ping_many` (used by the monitor,
  the Ping column and the retry pre-check) never pings a refused address and reports it as down, in the same
  order as the input (checked at runtime with a patched `ping_host`).
- **Tests:** `tests/unit/shared/test_may_ping.py` (5 tests).

### A12: Backup start is serialised only within one process. Low. **Fixed**

- **File:** `infrastructure/backups/backup_jobs.py:27,126`.
- `job_running()` followed by `BackupJob.create` is guarded by a `threading.Lock`. The supported deployment is
  one `manage.py serve` process (systemd unit), where this is correct. With gunicorn workers plus
  `run_background` (mentioned in `config/background.py`), two jobs could start at once. A PostgreSQL advisory
  lock (`pg_advisory_xact_lock`) around the check-and-create would make it safe across processes.
- **Fix:** `infrastructure/shared/db_locks.py` `advisory_xact_lock(key)` opens a transaction and takes the
  PostgreSQL advisory lock. `start_job` holds it (together with the thread lock) until the new job row is
  committed; the job thread starts only after the commit. A second process waits and then sees the running job.
- **Tests:** `tests/unit/shared/test_db_locks.py` (the SQL runs inside the transaction, before the work). The
  real two-process behaviour needs PostgreSQL and was not run on the development PC.

### A13: waitress runs 8 threads; long downloads can occupy them. Low. Open

- **File:** `core/management/commands/serve.py:18`.
- Downloads, PDFs and config search hold a thread for their whole duration (now up to 600 s through nginx).
  A few at once delay every other page. Consider `--threads 16` in `deploy/systemd/vault.service` on big
  servers, or stream ZIPs.

### A14: Session revocation scans all live sessions. Low. Open

- **File:** `infrastructure/accounts/adapters.py:168`.
- Disabling a user or changing a password decodes every non-expired `django_session` row. That is fine for a
  panel with tens of users. Storing the user id on the session (or a `user_sessions` table) would make it
  O(1).

### Informational (checked, no change needed)

| # | Area | Result |
|---|---|---|
| I1 | RBAC | Every JSON endpoint is wrapped in `@api(...)` with an explicit role per method (all 56 `@api` views in `presentation/*/views.py` were checked; the non-API views are the sign-in, setup and logout pages). Pages check the role in `core/views.py _render_page`. Self-demotion, last-admin and superuser rules are in `domain/accounts/rules.py` and enforced under `select_for_update`. |
| I2 | SQL injection | All raw SQL (`infrastructure/radius/selectors.py`) uses `%s` parameters; dynamic parts are only fixed column names and placeholder lists. `ILIKE` input is escaped (`\`, `%`, `_`). |
| I3 | Command injection | `subprocess` is always called with argument lists (`ping`, `fping` via stdin, `sudo systemctl`, the firewall script); host names pass `HOSTRX` (cannot start with `-`). |
| I4 | XSS | Page JS builds HTML with template strings. Every server-derived value checked goes through `esc()` (users, NAS, Device Setup, toasts, confirm dialogs use `textContent`). Templates use autoescape plus `json_script`. A strict CSP (`script-src 'self'`) backs this up. |
| I5 | Path traversal | `repositories.resolve()` / `folder_of()` resolve and check the parent folder; only `.txt` files are served. |
| I6 | Accessibility | All `<input>/<select>/<textarea>` in the templates have a label (`for=`, wrapping `<label>`, `aria-label` or `title`). Muted text contrast is 5.8:1 to 6.3:1 in light and 6.7:1 to 7.6:1 in dark (WCAG AA needs 4.5:1). |

Other areas checked with no finding: session settings (HttpOnly, SameSite=Lax, 15-minute idle, 24-hour
absolute, rotation on sign-in), CSRF on every unsafe method, login lockout (per address / per account /
per address+account, locked as one step), `_safe_next` open-redirect protection, first-run setup refused
through a proxy, Fernet `MultiFernet` with key rotation, key files created atomically with 0600, SSH host-key
pinning per device, syslog TCP framing limits (`MAX_FRAME`) and per-device rate limits, `X-Forwarded-For`
trusted only from loopback, `.env` 640 root:vault, systemd `ProtectSystem=full`, the firewall sync script
validating every address, and the sudoers rule limited to one command.

## Files changed on `audit-fixes`

```
application/backups/use_cases.py            summary_pdf(show_users)
core/netguard.py                            may_ping(): ping follows the SSH address rules (A11)
infrastructure/backups/backup_jobs.py       start_job under a PostgreSQL advisory lock (A12)
infrastructure/monitoring/services.py       ping_many skips refused addresses (A11)
infrastructure/shared/db_locks.py           advisory_xact_lock() (A12)
deploy/nginx/nginx-dbms.conf                long-running download / report location (600 s)
domain/backups/ports.py                     SummaryReport.build_pdf(show_users)
domain/devices/command_policy.py            MikroTik action verbs and file= refused
infrastructure/backups/repositories.py      spooled ZIPs
infrastructure/backups/ssh_client.py        probe only a vetted address
infrastructure/backups/summary_report.py    names for admins only, escaped
presentation/backups/views.py               passes the role to the PDF
presentation/commandlog/views.py            csv_safe on every column, duplicate removed
tests/unit/...                              14 new tests
docs/audit/                                 this report and the remediation plan
```

No database schema change, no JavaScript / CSS change (so no `?v=` bump was needed), and no change to the RADIUS
user Disable / Enable feature.
