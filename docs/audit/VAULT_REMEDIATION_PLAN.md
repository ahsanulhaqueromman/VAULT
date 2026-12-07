# VAULT remediation plan

Companion to [VAULT_AUDIT_REPORT.md](VAULT_AUDIT_REPORT.md). Effort: **S** = under half a day, **M** = 1 to 2
days, **L** = 3 or more days (including tests and a check on a staging server).

## 1. Fixed on branch `audit-fixes` (ready to merge)

| # | Severity | What changed | Verified by |
|---|---|---|---|
| A1 | Medium | MikroTik custom commands: no RouterOS action (`add`, `remove`, `set`, `disable`, `run`, `reset-configuration`, …) before `print` / `export`; `file=` / `to-file=` refused for every command | 2 new unit tests; every built-in vendor command still passes |
| A2 | Medium | Summary PDF lists RADIUS usernames only for administrators; names are XML-escaped | 1 new unit test |
| A3 | Medium | Download ZIPs spool to a temporary file above 32 MiB instead of growing in RAM | 2 new unit tests (memory and on-disk paths, masking kept) |
| A4 | Medium | nginx template: 600 s read timeout for the ZIP downloads, summary PDF, compliance CSV and config search | Reviewed; `install.sh` writes it for new installs |
| A5 | Low | Failed-SSH explanation probes only the netguard-approved address | 2 new unit tests |
| A6, A7 | Low | Session Log CSV: every column through `core.utils.csv_safe`; duplicate helper removed | Existing tests and pyflakes |
| A11 | Low | Ping monitor, Ping column and retry pre-check follow `DBMS_ALLOWED_NETWORKS` and never ping special-use addresses | 5 new unit tests and a runtime check |
| A12 | Low | Starting a backup job takes a PostgreSQL advisory lock, so two processes cannot start two jobs | 2 new unit tests |

Results on the branch: 265 unit tests pass (251 before), `check_architecture` OK, `manage.py check` and
`check --deploy` clean.

### After merging: steps on each existing server

1. **nginx (A4).** Existing sites are not rewritten by an update. Copy the new `location ~ ^/api/(download-all|…)`
   block from `deploy/nginx/nginx-dbms.conf` into `/etc/nginx/sites-available/dbms`, above `location /api/`
   (keep your own port), then `sudo nginx -t && sudo systemctl reload nginx`. Effort **S**.
2. **Custom commands (A1).** Check Device Inventory for devices whose custom command now fails with "Command
   blocked by safety guard" and change them to a read-only command. Effort **S**.
3. Restart the service (`sudo systemctl restart vault`) as for every update.

## 2. Remaining work, by priority

| Priority | # | Severity | Work | Effort |
|---|---|---|---|---|
| 1 | A12 (test) | Low | A12 is fixed; add a two-process test against PostgreSQL to the e2e workflow to prove it there | S |
| 2 | A10 | Low | Authentication Audit: page the login list (for example 1,000 rows plus "Load more", keyset on `id`) instead of 20,000 rows at once; `radius.js` table renderer | M |
| 3 | A8 | Low | Device Inventory: server-side paging, sort and search for `GET /api/devices` (keep the full list for the global search box with a lighter `id, name, ip` endpoint); update `devices.js` and bump its `?v=` in `base.html` | L |
| 4 | A13 | Low | Raise waitress threads on large servers (`--threads 16` in `vault.service`) or stream ZIPs with `zipfile` into a pipe, so long downloads cannot occupy all threads | S (threads) / M (streaming) |
| 5 | A14 | Low | Store the user id with each session (custom session store or a small `user_sessions` table) so revocation does not decode every session row | M |

### Carried over from `docs/security/AUDIT_REPORT.md` (still open, by design or outside the code)

S1 (UDP syslog spoofing: anti-spoofing ACL / uRPF at the network edge), S2 (unsalted NT hash, needed by MikroTik
MS-CHAP), S3 (NAS secrets readable by FreeRADIUS), S6 (trust on first use of SSH host keys), S7 (syslog over TCP
is unencrypted), S9 (`X-Forwarded-For` trusted from 127.0.0.1), S11 (Pillow 12 on Python 3.10). Their
mitigations are described there.

## 3. Suggested order

1. Merge `audit-fixes`, then do the two server steps in section 1 (same day).
2. A10, then A8 (the two large-inventory UI changes). Each needs a browser check on a staging server with a
   realistic data set (20,000 devices, 30,000 RADIUS users), which the unit tests cannot cover.
3. A13 and A14 when convenient. A9 was measured (0.4 s for 20,000 logins) and needs no change.
