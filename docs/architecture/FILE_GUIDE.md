# File guide

Which file does what. Read [ARCHITECTURE.md](ARCHITECTURE.md) first for the big picture and the layer rules.

The project has two halves: `backend/` (Python) and `frontend/` (HTML, CSS, JavaScript). The backend follows
Clean Architecture: four layers, one folder per app inside each. Python paths in this guide are inside `backend/`;
run `manage.py` and the tests from there.

| Layer | Folder | Files | Main job |
|---|---|---|---|
| Domain | `domain/<app>/` | `entities.py`, `rules.py`, `ports.py`, `vendors.py`, `command_policy.py`, `secret_masking.py`, `job_summary.py`, `syslog_parsers.py`, `radius_events.py`, `sessions.py` | The rules, pure Python (no Django, no database), unit-tested |
| Application | `application/<app>/` | `use_cases.py` | Use cases of `devices` and `accounts`, working through the ports |
| Infrastructure | `infrastructure/<app>/` | `models.py`, `migrations/`, `apps.py`, `admin.py`, `selectors.py` / `queries.py`, `services.py`, `repositories.py`, `adapters.py` (+ `ssh_client.py`, `backup_jobs.py`, `change_reports.py`, `syslog_receiver.py`, `cache_keys.py`) | Tables, reads, changes, backup files, the FreeRADIUS database, SSH, the OS |
| Presentation | `presentation/<app>/` | `views.py`, `urls.py`, `serializers.py` | Receive the request, send the response; passwords never leave the server |
| Frontend | `frontend/` | `templates/` (HTML), `public/` (CSS, JS, images, served at `/static/`) | What the browser shows; talks to the backend only through `/api/` |

`config/container.py` connects presentation to the rest. Shared code is in `core/`.

## Where to start

| I want to change... | Open this file |
|---|---|
| The menu, a page's URL, title or who may open it | `core/pages.py` |
| A page's layout or text | `frontend/templates/<area>/<page>.html` (for example `frontend/templates/devices/index.html`) |
| The side menu, top bar or a shared pop-up | `frontend/templates/base.html`, `frontend/templates/components/` |
| What a page does (buttons, tables) | `frontend/public/js/pages/<page>.js` |
| Notifications, API calls, dates, pager | `frontend/public/js/core/helpers.js` |
| Colours, spacing, the look | `frontend/public/css/app.css` (tokens at the top); sign-in page: `frontend/public/css/auth.css` |
| Sign-in page | `frontend/templates/accounts/auth.html`, `presentation/accounts/views.py`, `frontend/public/js/pages/auth.js` |
| Supported device types (Cisco, Huawei, Fortinet ...) | `domain/devices/vendors.py` |
| A list or number shown on a page (database read) | `infrastructure/<app>/selectors.py` (devices, accounts: `queries.py`) |
| A rule with no I/O (validation, masking, parsing) | `domain/<app>/` (with a test in `tests/unit/<app>/`) |
| A change (add, edit, delete, start) | `application/<app>/use_cases.py` (devices, accounts), else `infrastructure/<app>/services.py` |
| What presentation may call | `config/container.py` |
| A table or a column | `infrastructure/<app>/models.py`, then `python manage.py makemigrations` |
| The layer rules and their check | `core/architecture.py`, `python manage.py check_architecture` |
| How a backup is taken from a device (SSH) | `infrastructure/backups/ssh_client.py` |
| When a backup is saved or skipped | `infrastructure/backups/services.py` |
| Where backup files are stored on disk | `infrastructure/backups/repositories.py` |
| Background backup jobs (parallel, progress) | `infrastructure/backups/backup_jobs.py` |
| Ping and the background ping monitor | `infrastructure/monitoring/services.py` |
| Dashboard numbers (Needs attention, recent changes, logins, health) | `infrastructure/monitoring/selectors.py`, `frontend/public/js/pages/dashboard.js` |
| Settings page, automatic backup timer | `infrastructure/scheduling/services.py` |
| Web users, roles, sign-in lockout | `application/accounts/use_cases.py`, `domain/accounts/rules.py`, `infrastructure/accounts/models.py` |
| The audit trail (who did what, sign-in history) | `application/audit/use_cases.py`, `domain/audit/rules.py`, `infrastructure/audit/` |
| Devices (inventory, credentials, import) | `application/devices/use_cases.py`, `domain/devices/`, `infrastructure/devices/` |
| Secrets hidden from non-administrators | `domain/backups/secret_masking.py` |
| RADIUS users, levels, NAS, audit | `infrastructure/radius/services.py`, `presentation/radius/views.py` |
| FreeRADIUS policies and setup scripts | `deploy/radius/` |
| Session Log: syslog receiver, vendor message formats | `infrastructure/commandlog/syslog_receiver.py`, `domain/commandlog/syslog_parsers.py` |
| Server settings (environment) | `config/settings/base.py` and `.env` |

## Project layout

```
backend/                 ALL PYTHON CODE (manage.py, requirements.txt, the folders below down to tests/)

config/                  Django project
  settings/              base.py: every setting, read from environment variables / .env
                         production.py: the default; development.py: DJANGO_ENV=development
  urls.py                URL table: one URL per page (from core/pages.py) + each app's presentation/<app>/urls.py
  wsgi.py                Entry point for waitress
  background.py          Starts the scheduler, ping monitor and clean-up threads
  container.py           Composition root: builds the use cases, hands presentation the services

core/                    Shared kernel, used by the outer layers
  pages.py               THE PAGE REGISTRY: every screen, its URL, menu group, template, icon and role
  views.py               Renders a page (base.html + the page's template), /healthz, /robots.txt
  api.py                 @api(...) decorator: method and role check for every JSON endpoint
  exceptions.py          ApiError: raised anywhere, shown to the browser as {"error": ...}
  middleware.py          Security headers on every response
  crypto.py, keys.py     Device-password encryption (Fernet) and key files
  netguard.py            Which addresses SSH and ping may reach
  alerts.py              Optional e-mail / Telegram alerts for failed backups
  utils.py, period.py    Date formats, CSV safety, report periods
  architecture.py        The layer rules (python manage.py check_architecture)
  management/commands/   serve, syslog_receive, check_architecture, verify_backups, system_health,
                         backup_retention, radius_init, ...

domain/                  INNER: pure rules, no Django / database / network
  accounts/ devices/     entities.py, rules.py, ports.py (the interfaces infrastructure implements)
  audit/                 entities.py (AuditEntry), rules.py (clean one-line values, sign-in actions), ports.py
  devices/vendors.py     Vendor table: login driver, backup command, name parser
  devices/command_policy.py  Which custom backup commands are allowed (read-only, maskable output)
  backups/secret_masking.py  Passwords, keys, communities hidden from non-administrators
  backups/folder_ownership.py  Which device owns a backup folder name
  backups/job_summary.py       A finished backup job in a few numbers (Backup Jobs page)
  commandlog/syslog_parsers.py  One syslog line -> user action (Huawei, Cisco, Juniper, MikroTik, Fortinet)
  commandlog/radius_events.py   RADIUS logins / logouts -> Session Log events (NAT, user address)
  commandlog/sessions.py        Events -> sessions: login to logout, refreshes, shared accounts, risky commands
  shared/                actor, errors, common ports

application/             Use cases (domain only)
  accounts/use_cases.py  Sign in, lockout, user changes
  devices/use_cases.py   Add / edit / delete devices, saved logins
  audit/use_cases.py     Record an action; the administrative trail; sign-in history and its numbers

infrastructure/          OUTER: one folder per app; Django apps (models.py, migrations/, apps.py, admin.py)
  accounts/ devices/     adapters.py / repositories.py (implement the ports), queries.py (reads)
  backups/               selectors.py, services.py (back up one device, versions, housekeeping)
  backups/backup_jobs.py        Parallel backup jobs in a background thread (second pass, retry queue)
  backups/change_reports.py     Change report (diff of versions per month range)
  backups/repositories.py  Backup files in data/backups/<device>/<YYYY>/<Mon>/<DD>/ (all-or-nothing saves)
  backups/ssh_client.py      SSH login to ONE device and read its configuration
  audit/repositories.py      The audit table (AuditStore port); hands out AuditEntry values, never rows
  backups/summary_report.py  The PDF summary report
  radius/                selectors.py, services.py (users, levels, NAS, FreeRADIUS restart)
  radius/repositories.py Sends the FreeRADIUS tables to the second database (`radius`)
  commandlog/            selectors.py (reads the events for sessions), services.py, syslog_receiver.py (manage.py syslog_receive)
  monitoring/            selectors.py (Dashboard), services.py (ping), cache_keys.py
  scheduling/            selectors.py, services.py (settings, the backup timer)
  shared/secret_box.py   Fernet encryption of device passwords
  shared/guarded.py      Database errors -> Unavailable (HTTP 503), lazy queries run here (used by the container)

presentation/            OUTER: one folder per app with views.py (+ urls.py); uses config/container.py
  shared/audit.py        record_audit(request, ...): who (the signed-in user) and from where (REMOTE_ADDR)
  devices/serializers.py Device -> JSON (passwords replaced by yes/no flags)

tests/unit/              Domain rules and use cases, no database (cd backend; python -m unittest discover -s tests/unit -t .)

frontend/                FRONTEND: what the browser gets (no Python); calls the backend at /api/
  templates/
    base.html            Frame of every page: side menu, top bar, shared pop-ups, scripts
    components/          _page_heading.html, dialogs.html (shared pop-ups), icons/*.svg (menu icons)
    errors/forbidden.html  "You do not have access" page (HTTP 403)
    dashboard/ devices/ backups/ reports/ jobs/ logs/ accounts/ settings/ radius/   one folder per screen
  public/                Served at /static/
    css/app.css          Application styles (design tokens first, then layout, components, pages, responsive)
    css/auth.css         Sign-in page styles
    js/core/             Shared by every page (see ARCHITECTURE.md, "Browser code")
    js/pages/            One file per page
    img/vendors/         Vendor logos

deploy/                  Server scripts (table with every script: deploy/README.md)
  install.sh             One command: install a new server or update an existing one
  uninstall.sh           Remove VAULT from a server
  maintenance/           backup_vault.sh (back up before an update), after_os_update.sh (read-only check),
                         harden.sh (firewall, rate limit), set-domain.sh (Let's Encrypt), enable_syslog.sh,
                         check_syslog.sh (why a device's logs do not arrive)
  systemd/               vault.service (web app), vault-syslog.service (Session Log receiver)
  nginx/                 nginx-dbms.conf: the HTTPS site in front of the app
  radius/                FreeRADIUS policies, enable_*.sh helpers, check_levels.sh (RADIUS health check)
  build/                 build_release.py (release zip), build_compiled.sh (build without .py sources)

docs/                    README.md (index); architecture/ (ARCHITECTURE, FILE_GUIDE = this file, BACKUP_RELIABILITY,
                         diagrams/), operations/ (DEPLOY, GIT-INSTALL, TROUBLESHOOTING), security/ (AUDIT_REPORT)
CONTRIBUTING.md          How to make the common changes (project root)
```

## The layer rules

Dependencies point inwards: `domain/` uses only the standard library, `application/` only `domain/`,
`infrastructure/` anything but presentation, and `presentation/` never imports `infrastructure/` or queries the
database or imports `django.db` (it calls `config/container.py`). Infrastructure never imports `config/`.
`core/` uses only `domain/` and Django. `python manage.py check_architecture`
checks it, and so does `tests/unit/test_architecture.py`.

## Scripts and their order

`frontend/templates/base.html` loads, in this order: `core/helpers.js`, `core/menu.js`, `core/account.js`,
`pages/dashboard.js`, `pages/devices.js`, `core/backup-jobs.js`, `pages/backups.js`, `pages/logs.js`,
`pages/users.js`, `pages/settings.js`, `pages/radius.js`, `pages/commands.js`, `pages/reports.js`, `pages/jobs.js`, `core/search.js`,
`core/start.js` (must come after every page loader), `core/responsive.js`.

| Page script | Page | Loader in `PAGE_INIT` |
|---|---|---|
| `dashboard.js` | Dashboard | `loadDashboard` |
| `devices.js` | Device Inventory (table, filters, ping, Add / Edit pop-ups, saved logins) | `loadDevices` |
| `backups.js` | Configuration Backups, one device's page, the viewer / compare pop-up | `loadBackups`, `loadDevicePage` |
| `reports.js` | Change Reports (month range, PDF / CSV) | `loadReport` |
| `jobs.js` | Backup Jobs | `loadJobs` |
| `logs.js` | Activity Logs and the audit trail | `loadLogs` |
| `users.js` | User Management and sign-in history | `loadUsers` |
| `settings.js` | System Settings and the capacity planner | `loadSettings` |
| `radius.js` | AAA Users, NAS Clients, Authentication Audit, Device Setup | `loadRadUsers`, `loadRadNas`, `loadRadAudit`, `loadRadSetup` |
| `commands.js` | Session Log | `loadCommands` |

## Things to know

- Migrations (`infrastructure/*/migrations/`) are generated by Django; do not edit or delete them.
- `logs/`, `data/`, `staticfiles/` and `__pycache__/` are created at run time; they are not source code.
- After changing a CSS or JS file, raise every `?v=` number in `frontend/templates/base.html` (and in
  `frontend/templates/accounts/auth.html` for the sign-in files) so browsers load the new version.
- Templates are cached in production: restart the service (`sudo systemctl restart vault`) after changing one.
