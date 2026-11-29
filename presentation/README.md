# Presentation layer

What the user sees and the `/api/` addresses. One folder per app, plus the HTML and the browser files.

| File / folder | Main job |
|---|---|
| `<app>/views.py` | Receive the request, check the role (`@api(GET="viewer")` ...), call what `config/container.py` gives it, send the response |
| `<app>/urls.py` | The app's `/api/` addresses |
| `devices/serializers.py` | Turn a device into JSON (passwords never leave the server) |
| `templates/` | HTML pages (`base.html` is the frame of every screen) and shared components |
| `static/` | `css/`, `js/core/` (shared scripts), `js/pages/` (one file per screen), `img/` |

Rules: no database query here (no `.objects.`) and no `infrastructure.*` import. Get use cases and
services from `config.container` (for example `container.backup_queries()`, `container.devices()`);
pure rules from `domain/` may be imported directly (for example `domain.backups.secret_masking`).

## Example: an operator presses "Backup now"

![Backup now: one request through the layers](../docs/diagrams/backup-now-flow.svg)

1. `presentation/backups/views.py` checks the role (`@api(POST="operator")`), records the audit entry and calls
   `container.backup_services()`.
2. `infrastructure/backups/services.py` picks the devices and `infrastructure/backups/backup_jobs.py` starts a background job.
3. `infrastructure/backups/ssh_client.py` logs in to the device over SSH and reads the configuration.
4. `infrastructure/backups/services.py` compares it with the last version: changed or unchanged.
5. `infrastructure/backups/repositories.py` saves the file; `infrastructure/backups/models.py` (BackupLog) records the result.
