# Presentation layer

What the user sees and the `/api/` addresses: one folder per app with its views, plus the HTML templates and
the browser files (CSS, JavaScript, images).

| File / folder | Main job |
|---|---|
| `<app>/views.py` | Receive the request, check the role (`@api(GET="viewer")` ...), call what `config/container.py` gives it, send the response |
| `<app>/urls.py` | The app's `/api/` addresses |
| `devices/serializers.py` | Turn a device into JSON (passwords never leave the server) |
| `templates/` | HTML pages: `base.html` frames every screen, one folder per screen, `components/` (dialogs, icons) |
| `static/` | `css/` (`app.css` design tokens first), `js/core/` (shared scripts), `js/pages/` (one file per screen), `img/` |

After changing a CSS or JS file, raise its `?v=` number in `templates/base.html` so browsers load the new
version.  

Rules: no database query here (no `.objects.`) and no `infrastructure.*` import. Get use cases from
`config.container` (for example `container.backups()`, `container.devices()`);
pure rules from `domain/` may be imported directly (for example `domain.backups.secret_masking`).

## Example: an operator presses "Backup now"

![Backup now: one request through the layers](../docs/architecture/diagrams/backup-now-flow.svg)

1. `presentation/backups/views.py` checks the role (`@api(POST="operator")`), calls `container.backups().start()`
   (`application/backups/use_cases.py`, which checks the device list) and records the audit entry.
2. `infrastructure/backups/services.py` picks the devices and `infrastructure/backups/backup_jobs.py` starts a background job.
3. `infrastructure/backups/ssh_client.py` logs in to the device over SSH and reads the configuration.
4. `infrastructure/backups/services.py` compares it with the last version: changed or unchanged.
5. `infrastructure/backups/repositories.py` saves the file; `infrastructure/backups/models.py` (BackupLog) records the result.
