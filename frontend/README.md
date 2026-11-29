# Frontend

Everything the browser gets: HTML templates, CSS, JavaScript and images. No Python lives here; the backend
(`domain/`, `application/`, `infrastructure/`, `presentation/`) sends the page frame and answers `/api/` calls.

| Folder | Main job |
|---|---|
| `templates/base.html` | Frame of every screen: side menu, top bar, shared pop-ups, the `<script>` list |
| `templates/<screen>/` | One folder per screen (dashboard, devices, backups, reports, jobs, logs, accounts, settings, radius) |
| `templates/components/` | Shared pieces: page heading, dialogs, menu icons (`icons/*.svg`) |
| `templates/errors/` | "You do not have access" (HTTP 403) |
| `public/css/` | `app.css` (design tokens first), `auth.css` (sign-in page) |
| `public/js/core/` | Shared by every page: API calls, notifications, menu, search, start-up |
| `public/js/pages/` | One file per screen; its loader is listed in `PAGE_INIT` (`js/core/start.js`) |
| `public/img/` | Vendor logos and images |

How the two halves talk:

- A page address (for example `/devices`) is registered in `core/pages.py`; the backend renders
  `templates/base.html` with that screen's template inside.
- The page's script then fetches its data from `/api/...` (JSON) and sends changes back the same way. Roles are
  checked on the server (`@api(...)` in `presentation/<app>/views.py`), never only in the browser.

After changing a CSS or JS file, raise its `?v=` number in `templates/base.html` (and `templates/accounts/auth.html`
for the sign-in files) so browsers load the new version. Templates are cached in production: restart the service
(`sudo systemctl restart vault`) after changing one.
