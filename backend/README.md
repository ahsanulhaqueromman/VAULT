# Backend

All the Python code: Django, the JSON API, the SSH backup engine, FreeRADIUS management and the Session Log.
Run `manage.py` and the tests from this folder. The browser side is in [frontend/](../frontend/README.md).

## Clean Architecture: four layers, one folder per feature in each

```
presentation/<feature>/  ──>  config/container.py  ──>  application/<feature>/  ──>  domain/<feature>/
   views.py, urls.py           composition root           use_cases.py                 entities, rules, ports
                                     │                                                       ▲
                                     └──────────>  infrastructure/<feature>/  ───────────────┘
                                                   models + migrations, queries, SSH, FreeRADIUS, files
```

| Layer | Folder | What lives there | May import |
|---|---|---|---|
| 1. Domain | `domain/<feature>/` | Business rules in pure Python: entities, rules, ports (interfaces), vendor table, secret masking, syslog parsers | the standard library only |
| 2. Application | `application/<feature>/` | Use cases: add a device, sign in, lock a user ... working through the ports | `domain/` |
| 3. Infrastructure | `infrastructure/<feature>/` | Django models and migrations, database reads (`selectors.py` / `queries.py`), adapters that implement the ports, SSH, backup files, FreeRADIUS, syslog, ping | anything but `presentation/` |
| 4. Presentation | `presentation/<feature>/` | HTTP: `views.py` (request in, JSON out, role check), `urls.py`, `serializers.py` | `domain/`, `core/`, the rest through `config/container.py` |

Features: `accounts` (web users), `audit` (who did what, sign-ins), `devices`, `backups`, `scheduling`, `monitoring` (Dashboard, ping), `radius`
(RADIUS / AAA), `commandlog` (Session Log). `shared/` holds what several features use.

| Other folder | Main job |
|---|---|
| `config/` | `settings/` (read from `../.env`), `urls.py`, `wsgi.py`, `container.py` - the one place that picks an adapter for every port - and `background.py`, which starts the periodic work |
| `core/` | Shared kernel: page registry (`pages.py`), `@api` role check, errors, security headers, encryption, the architecture check, every `manage.py` command. Uses only `domain/` and Django |
| `tests/unit/` | Fast tests of the rules and use cases, no database |

## Checks

```bash
python manage.py check_architecture            # every import points inwards
python -m unittest discover -s tests/unit -t .  # rules and use cases
python manage.py check
```

Where to change what: [docs/architecture/FILE_GUIDE.md](../docs/architecture/FILE_GUIDE.md). The why: [docs/architecture/ARCHITECTURE.md](../docs/architecture/ARCHITECTURE.md).
