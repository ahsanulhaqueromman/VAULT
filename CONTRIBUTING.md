# Contributing

How to make the common changes without breaking anything. Background: [ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md).

New here? Issues labelled [`good first issue`](https://github.com/ahsanulhaqueromman/VAULT/labels/good%20first%20issue)
are small and self-contained. Comment on one before you start so two people do not work on it. Everyone taking
part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Run it on your computer

VAULT needs PostgreSQL 14+. Create a database as in the README
("Database"), put `DBMS_DB_*` in `.env` (in the project folder, next to `manage.py`), then:

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt  # Windows: .venv\Scripts\pip
python manage.py migrate
python manage.py createsuperuser
python manage.py serve --port 8000
```

Open http://127.0.0.1:8000. RADIUS pages need a FreeRADIUS PostgreSQL database (`RADIUS_DB_*` in `.env`); without
one they show "RADIUS database is not reachable", and everything else works.

## Run with Docker

For development only (servers use `deploy/install.sh`). Needs Docker with Compose v2. `docker-compose.yml` starts
PostgreSQL 16 with both databases (VAULT's and FreeRADIUS's, with the FreeRADIUS tables loaded), then VAULT:

```bash
cp .env.example .env
# in .env: set DBMS_DB_PASSWORD and RADIUS_DB_PASSWORD, and uncomment and set POSTGRES_PASSWORD
docker compose up --build
```

Open http://127.0.0.1:8000: the first visit creates the first administrator. The project folder is mounted into
the container, so after a code change run `docker compose restart vault`; rebuild (`--build`) only when
`requirements.txt` changes. Backups and keys stay in the `vault-data` volume. The databases are created on the first
start only: after changing a database name, user or password in `.env`, run `docker compose down -v` (this deletes
the development databases) and start again. The RADIUS pages work; FreeRADIUS itself and the Session Log syslog
receiver are not started, so devices cannot log in through this setup.

## Add a page

1. **Registry**: add a `Page(...)` to `PAGES` in `core/pages.py` (key, URL path, title, menu group,
   template, icon, role). The URL, menu item, breadcrumb and access check come from this one line.
2. **Template**: create it, for example `presentation/templates/inventory/racks.html`:

   ```django
   {% extends "base.html" %}
   {# Racks (/racks): what this page shows. Data: pages/racks.js #}
   {% block content %}
   <section id="racks">
     <div class="title"><div>{% include "components/_page_heading.html" with title=page.title subtitle="One sentence on what this page is for." %}</div></div>
     <div id="rackList"></div>
   </section>
   {% endblock %}
   ```
3. **Icon**: `presentation/templates/components/icons/<icon>.svg` (18 × 18, `stroke="currentColor"`).
4. **Script**: `presentation/static/js/pages/racks.js` with a loader `async function loadRacks(){...}`. Bind buttons with
   `$o("#id")` so the file is harmless on other pages. Add the `<script>` to `presentation/templates/base.html` before
   `core/search.js`, and `racks:loadRacks` to `PAGE_INIT` in `presentation/static/js/core/start.js`.
5. **API**: rules in `domain/<app>/`, reads in `infrastructure/<app>/selectors.py`, changes in
   `infrastructure/<app>/services.py` (or a use case in `application/<app>/`), an accessor in
   `config/container.py`, and the endpoint in `presentation/<app>/views.py` with `@api(GET="viewer", ...)` plus its `urls.py` (see "Add a JSON endpoint").

## Where does my code go?

| You are writing... | Put it in | Never in |
|---|---|---|
| reading the request, the answer, the audit entry | `presentation/<app>/views.py` | |
| a rule or validation with no I/O (parse, check, mask, compare) | `domain/<app>/` + a test in `tests/unit/<app>/` | `views.py`, anything with Django |
| a use case over ports (devices, accounts) | `application/<app>/use_cases.py` | `views.py` |
| a change that does I/O (save, start a job, restart FreeRADIUS) | `infrastructure/<app>/services.py` | `views.py`, `domain/` |
| a database query that only reads | `infrastructure/<app>/selectors.py` (devices, accounts: `queries.py`) | `views.py`, `domain/` |
| talking to a device, files, the OS, FreeRADIUS | `infrastructure/<app>/` (`ssh_client.py`, `repositories.py` ...) | `views.py`, `domain/` |
| a table or a column | `infrastructure/<app>/models.py` | anywhere else |
| giving presentation something new to call | `config/container.py` | |

`python manage.py check_architecture` tells you at once when something is in the wrong place.

## Add a JSON endpoint

```python
# domain/inventory/rules.py            - pure rule, unit-tested
def rack_name_problem(name):
    return "" if name else "Enter a name for the rack."

# infrastructure/inventory/selectors.py - reads
def racks():
    return [{"id": r.id, "name": r.name} for r in Rack.objects.order_by("name")]

# infrastructure/inventory/services.py  - changes
def create_rack(name):
    problem = rules.rack_name_problem(name)
    if problem:
        raise ApiError(400, problem)                         # shown to the user as a clear message
    return Rack.objects.create(name=name)

# config/container.py                   - what presentation may call
def inventory_queries():
    from infrastructure.inventory import selectors
    return selectors

def inventory_services():
    from infrastructure.inventory import services
    return services

# presentation/inventory/views.py       - HTTP only
selectors = container.inventory_queries()
services = container.inventory_services()

@api(GET="viewer", POST="operator")          # method -> lowest role allowed
def racks(request):
    if request.method == "GET":
        return JsonResponse({"racks": selectors.racks()})
    rack = services.create_rack((parse_json(request).get("name") or "").strip())
    record_audit(request, "rack.create", rack.name)
    return JsonResponse({"id": rack.id}, status=201)
```

Error messages are shown to users as notifications: write them as a full sentence that says what to do.

## Add a device vendor

One entry in `domain/devices/vendors.py` (login driver and backup command). Optional: a logo in
`presentation/static/img/vendors/` and its name in `VENDOR_LOGO` in `presentation/static/js/pages/devices.js`.

## Notifications and texts

- `toast("The device was added.", {title:"Device added"})`: success. Types: `success`, `info`, `warning`,
  `error`. Errors stay until closed. Add `action:{label:"Open", run:()=>showTab("logs")}` for a next step.
- `confirmAction({...})` before anything destructive; `errorState(what, err)` when a section cannot load.
- Write titles in Title Case ("Device added"), messages as sentences that say what happened and what to do.
  Never show stack traces, paths or database errors: log them on the server instead.

## Before you ship

- `python manage.py check_architecture`, `python manage.py check --deploy` and `python -m pyflakes domain application infrastructure presentation core config`
  must be clean.
- Open every page in the browser (desktop and phone width) with an Administrator and a Viewer account; the
  browser console must show no errors.
- Run the repeatable browser smoke checks against a configured VAULT server:

  ```bash
  python -m pip install -r requirements-e2e.txt
  python -m playwright install chromium
  VAULT_E2E_ADMIN_USERNAME=admin VAULT_E2E_ADMIN_PASSWORD='...' \
    VAULT_E2E_VIEWER_USERNAME=viewer VAULT_E2E_VIEWER_PASSWORD='...' \
    python -m unittest tests.e2e.test_browser_smoke
  ```

  The checks cover sign-in to Dashboard, Administrator and Viewer access, theme persistence,
  and the mobile menu/layout. Pull requests also run them in GitHub Actions.
- Raise the `?v=` numbers in `presentation/templates/base.html` if CSS or JS changed.
- Write a clear commit message: the Git log is the change history.
- Build the release zip with `python deploy/build/build_release.py` (it leaves out `.env`, the runtime `data/` and
  `logs/` folders, caches and tests, and stops if any template, static file or module is missing).
  Do not zip by hand: excluding a folder name such as `logs` by hand also drops `presentation/templates/logs/`.
  Deploy it with [DEPLOY.md](docs/operations/DEPLOY.md).

## Pull requests, issues and releases

- **Branch and pull request.** Work on a branch named for the change (`radius-crypt-password`,
  `fortigate-paging-speed`), never directly on `main`. The pull request form (`.github/PULL_REQUEST_TEMPLATE.md`)
  asks what changed, why, what an operator must do on the server after `install.sh`, and which devices it was
  tried on. CODEOWNERS asks the maintainer for a review.
- **Checks.** Every pull request runs the unit tests, the architecture check and the browser smoke tests
  (`browser-smoke.yml`) and pip-audit (`security.yml`). Merge only when both are green.
- **Labels.** Give each pull request one label: `security`, `enhancement`, `bug`, `backup`, `radius`, `deploy`,
  `documentation` or `dependencies`. They sort the release notes (`.github/release.yml`); `skip-changelog` leaves
  one out.
- **Issues.** Use the Bug report or Feature request form. Never paste a password, shared secret, key,
  configuration file or real public address. Security problems go through [SECURITY.md](SECURITY.md), not an issue.
- **Releases.** Tag a tested `main` as `vYYYY.MM.DD` (for example `v2026.12.05`), then on GitHub: Releases →
  Draft a new release → choose the tag → **Generate release notes**. There is no changelog file to keep up to date.
- **Line endings** are LF (`.gitattributes`, `.editorconfig`), so the shell scripts in `deploy/` run on the server
  even when the folder was copied from a Windows checkout.
