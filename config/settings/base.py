"""
Django settings for VAULT.

Every deployment choice comes from an environment variable (or a `.env` file in the project
folder) so the same code runs on a laptop and on a server. See `.env.example` for the full list.
"""
import os
import secrets
import sys
from pathlib import Path

from core.environment import data_directory, load_dotenv
from core.keys import load_or_create_key

BASE_DIR = Path(__file__).resolve().parents[2]          # config/settings/base.py -> project root


# ---------- tiny .env loader (no extra dependency) ----------
load_dotenv(BASE_DIR / ".env", os.environ)


def env_int(name, default):
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return int(default)
    try:
        return int(raw.strip())
    except ValueError:
        sys.exit(f"Environment variable {name} must be a whole number")


def env_flag(name, default=False):
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def env_list(name, default=""):
    raw = os.environ.get(name)
    text = default if raw is None or not raw.strip() else raw
    return [x.strip() for x in text.split(",") if x.strip()]


# ---------- data folders (database, backups, keys) ----------
DATA_DIR = data_directory(BASE_DIR, os.environ)
BACKUP_DIR = DATA_DIR / "backups"
BACKUP_DIR.mkdir(parents=True, exist_ok=True)
BACKUP_COMPRESSION = env_flag("DBMS_BACKUP_COMPRESSION", False)

# Fernet key that encrypts device passwords. Never overwrite it: old passwords would become unreadable.
FERNET_KEY_FILE = DATA_DIR / "secret.key"

# ---------- core Django ----------
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY") or \
    load_or_create_key(DATA_DIR / "session.key", lambda: secrets.token_bytes(32)).hex()
DEBUG = env_flag("DJANGO_DEBUG")
ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1")   # add the server IP / domain in .env
CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS")
ENABLE_ADMIN_SITE = env_flag("DBMS_ENABLE_ADMIN")       # Django's /admin/ is OFF unless you ask for it
ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # project apps (one folder per responsibility, see README)
    "core",                 # shared kernel: pages, API helpers, background tasks, manage.py commands
    "infrastructure.accounts",
    "infrastructure.devices",   # devices: Clean Architecture (domain / application / infrastructure)
    "infrastructure.audit",     # audit trail: who did what, sign-ins (used by every feature)
    "infrastructure.backups",
    "infrastructure.scheduling",
    "infrastructure.monitoring",
    "infrastructure.racks",           # Data Center Racks: physical rack elevations & U capacity
    "infrastructure.snmp",            # SNMPv2c: profiles, inventory/uptime polling, live interfaces & LLDP/CDP
    "infrastructure.radius",          # RADIUS Admin: FreeRADIUS users, devices (NAS) and audit
    "infrastructure.commandlog",      # Command History: who ran which command on a device (device syslog)
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    # Compress pages, API answers (device lists, logs) and CSS / JS on the way out: nginx does not compress
    # proxied answers by default.
    "django.middleware.gzip.GZipMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",       # serves /static/ without nginx
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "core.middleware.SecurityHeadersMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "core.middleware.ActiveUserMiddleware",
    "presentation.accounts.session_source.SessionSourceMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
]

TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [BASE_DIR / "presentation" / "templates"],
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages",
    ]},
}]

# ---------- database ----------
# PostgreSQL 14+ only: every table (devices, jobs, logs, settings, users, sessions) lives there.
# Passwords are read from .env only, never written in the code.
DB_ENGINE = os.environ.get("DBMS_DB_ENGINE", "postgresql").strip().lower()
if DB_ENGINE not in ("postgresql", "postgres"):
    sys.exit("VAULT uses PostgreSQL only. Set DBMS_DB_ENGINE=postgresql and the DBMS_DB_* settings in .env.")


def _pg_options(prefix):
    """Connection options; <prefix>_SSLMODE=require/verify-full when the database is on another host."""
    sslmode = os.environ.get(f"{prefix}_SSLMODE", "").strip()
    opts = {"connect_timeout": 10, "application_name": "vault"}
    if sslmode:
        opts["sslmode"] = sslmode
    return opts


DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("DBMS_DB_NAME", "dbms"),
        "USER": os.environ.get("DBMS_DB_USER", "dbms"),
        "PASSWORD": os.environ.get("DBMS_DB_PASSWORD", ""),
        "HOST": os.environ.get("DBMS_DB_HOST", "127.0.0.1"),
        "PORT": os.environ.get("DBMS_DB_PORT", "5432"),
        "CONN_MAX_AGE": 60,
        "CONN_HEALTH_CHECKS": True,      # long backup jobs outlive idle connections
        "OPTIONS": _pg_options("DBMS_DB"),
    }
}
if not DATABASES["default"]["PASSWORD"]:
    sys.exit("DBMS_DB_PASSWORD is not set. Add it to the .env file.")

# ---------- RADIUS Admin: second database, shared with FreeRADIUS ----------
# The rad* and nas tables come from the FreeRADIUS PostgreSQL schema.sql; infrastructure/radius/repositories.py
# sends the RADIUS pages to this database and keeps every other table in "default".
DATABASES["radius"] = {
    "ENGINE": "django.db.backends.postgresql",
    "NAME": os.environ.get("RADIUS_DB_NAME", "radius"),
    "USER": os.environ.get("RADIUS_DB_USER", "radius"),
    "PASSWORD": os.environ.get("RADIUS_DB_PASSWORD", ""),      # set it in .env; never in the code
    "HOST": os.environ.get("RADIUS_DB_HOST", "127.0.0.1"),
    "PORT": os.environ.get("RADIUS_DB_PORT", "5432"),
    "CONN_MAX_AGE": 60,
    "CONN_HEALTH_CHECKS": True,
    "OPTIONS": _pg_options("RADIUS_DB"),
}
DATABASE_ROUTERS = ["infrastructure.radius.repositories.RadiusRouter"]
# FreeRADIUS reads the nas table only at start, so it is restarted after a device is added or removed.
RADIUS_RELOAD_CMD = os.environ.get("RADIUS_RELOAD_CMD", "sudo -n /usr/bin/systemctl restart freeradius")
# 1 = FreeRADIUS looks new switches up in the nas table on their first request (deploy/radius/
# enable_dynamic_clients.sh), so adding a switch needs no FreeRADIUS restart (no "dead time" on switches)
RADIUS_DYNAMIC_CLIENTS = env_flag("RADIUS_DYNAMIC_CLIENTS")
# Keeps UDP 1812/1813 open in ufw only for the devices on NAS Clients, run after a device is added or
# removed. Set by deploy/radius/enable_firewall_sync.sh (sudo -n /usr/local/sbin/vault-radius-firewall); empty = off
RADIUS_FIREWALL_CMD = os.environ.get("RADIUS_FIREWALL_CMD", "").strip()
# New RADIUS passwords use SHA-512-crypt for PAP and the NT hash for MS-CHAPv2 / MikroTik
# (infrastructure/radius/services.py password_rows).

# ---------- caches ----------
# Derived summaries are process-local. Ping state and authentication counters live in PostgreSQL.
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "vault-default",
        "OPTIONS": {"MAX_ENTRIES": 10000, "CULL_FREQUENCY": 4},
    },
}

# ---------- users and sessions ----------
AUTH_USER_MODEL = "accounts.User"
# Password rules (used by the Users page, the first-run setup and "change my password").
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]
LOGIN_URL = "login"
# Authentication lifetime: standard sign-in uses a browser-session cookie + 15-minute idle timeout
# enforced by ActiveUserMiddleware independently of background polls. Viewers may enable "Keep me signed in"
# for SESSION_REMEMBER_DAYS (default 7 days). Admin/operator sessions always use idle/absolute limits.
SESSION_MINUTES = max(5, min(env_int("DBMS_SESSION_MINUTES", 15), 24 * 60))
SESSION_COOKIE_AGE = SESSION_MINUTES * 60
SESSION_REMEMBER_DAYS = max(1, min(env_int("DBMS_REMEMBER_DAYS", 7), 90))
SESSION_REMEMBER_SECONDS = SESSION_REMEMBER_DAYS * 24 * 60 * 60
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_SAVE_EVERY_REQUEST = True
SESSION_COOKIE_NAME = "dbms_session"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_HTTPONLY = False                  # the page's JavaScript reads it and sends X-CSRFToken
CSRF_FAILURE_VIEW = "core.views.csrf_failure"
DATA_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024

# ---------- HTTPS / reverse proxy ----------
SECURE_SSL_REDIRECT = env_flag("DBMS_FORCE_HTTPS")
# HTTPS-only cookies and HSTS: set to 1 only when served over HTTPS. Forcing HTTPS implies them, so a server
# that redirects to HTTPS can never send the session cookie over plain HTTP or miss HSTS.
SECURE_COOKIES = env_flag("DBMS_SECURE_COOKIES") or SECURE_SSL_REDIRECT
BEHIND_PROXY = env_flag("DBMS_BEHIND_PROXY")          # trust X-Forwarded-* from ONE reverse proxy
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = SECURE_COOKIES
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
# Deliberately NOT forced: HSTS for all subdomains / browser preload would also force HTTPS on every other
# service under the same domain, which this application cannot know about.
SILENCED_SYSTEM_CHECKS = ["security.W005", "security.W021"]
if SECURE_COOKIES:
    SECURE_HSTS_SECONDS = 31536000
if BEHIND_PROXY:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    USE_X_FORWARDED_HOST = True

# ---------- language, time ----------
LANGUAGE_CODE = "en-us"
TIME_ZONE = "Asia/Dhaka"      # fixed Bangladesh time for scheduler, database timestamps and UI
USE_TZ = True

# ---------- static files ----------
STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "presentation" / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"
try:
    STATIC_ROOT.mkdir(exist_ok=True)
except OSError:
    # Only collectstatic writes here; WhiteNoise serves from presentation/static/. A read-only program folder
    # must not stop every manage.py command (migrate, check, the syslog receiver) at import time.
    pass
WHITENOISE_USE_FINDERS = True                 # serve straight from presentation/static/ - collectstatic is optional
WHITENOISE_AUTOREFRESH = DEBUG
WHITENOISE_MIMETYPES = {".webmanifest": "application/manifest+json"}
# Every CSS / JS address carries ?v=<number> (presentation/templates/base.html) that changes with each release, so a
# browser may keep a file for a year. The default (60 s) made every page change ask about all 17 files again.
WHITENOISE_MAX_AGE = 0 if DEBUG else 365 * 24 * 60 * 60
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedStaticFilesStorage"},
}

# ---------- VAULT behaviour ----------
# ceiling for parallel SSH sessions on the Settings page. 50 suits up to ~10,000 devices a night; a very large
# inventory (20,000+) can raise it with DBMS_MAX_WORKERS (at most 200; needs RAM and an AAA server that copes).
MAX_WORKERS = max(1, min(env_int("DBMS_MAX_WORKERS", 50), 200))
WORKERS = max(1, min(env_int("WORKERS", 5), MAX_WORKERS))  # low-load default; the Settings page value wins
JOB_PROGRESS_BATCH = max(1, min(env_int("DBMS_PROGRESS_BATCH", 5), 25))
KEEP_VERSIONS = env_int("DBMS_KEEP_VERSIONS", 0)      # newest N backups per device, 0 = keep all
SSH_TIMEOUT = env_int("DBMS_SSH_TIMEOUT", 30)         # seconds; SSH connect/auth/banner timeout
PING_SECONDS = max(0, env_int("DBMS_PING_SECONDS", 100)) # low-load full-inventory ICMP interval; 0 = off
PING_WORKERS = max(1, min(env_int("DBMS_PING_WORKERS", 20), 64))   # ping_many() scales up for big inventories
PING_TIMEOUT_MS = max(250, min(env_int("DBMS_PING_TIMEOUT_MS", 1000), 5000))
PING_ATTEMPTS = max(1, min(env_int("DBMS_PING_ATTEMPTS", 1), 3))
SNMP_WORKERS = max(1, min(env_int("DBMS_SNMP_WORKERS", 5), 64))
# Bounded fleet work: a large due queue is processed in finite batches, without
# waiting a full minute between batches. Concurrency remains operator-configured.
SNMP_BATCH_DEVICES = max(64, min(env_int("DBMS_SNMP_BATCH_DEVICES", 256), 2048))
SNMP_BACKLOG_DELAY = max(2, min(env_int("DBMS_SNMP_BACKLOG_DELAY", 5), 60))
# Large-chassis table budgets are opt-in; the established defaults stay intact.
SNMP_MAX_WALK_ROWS = max(5000, min(env_int("DBMS_SNMP_MAX_WALK_ROWS", 5000), 50000))
SNMP_ADDRESS_WALK_PACKETS = max(256, min(env_int("DBMS_SNMP_ADDRESS_WALK_PACKETS", 256), 4096))
SNMP_ADDRESS_WALK_SECONDS = max(15, min(env_int("DBMS_SNMP_ADDRESS_WALK_SECONDS", 15), 120))
SNMP_POLL_DEADLINE_SECONDS = max(30, min(env_int("DBMS_SNMP_POLL_DEADLINE_SECONDS", 180), 600))
# Keep the existing low-memory backup-index budgets by default. Larger deployments
# may deliberately raise them; one bounded index worker stages rows on private disk.
IP_BACKUP_MAX_FACTS = max(1000, min(env_int("DBMS_IP_BACKUP_MAX_FACTS", 1_000_000), 3_000_000))
IP_BACKUP_MAX_BYTES = max(8, min(env_int("DBMS_IP_BACKUP_MAX_MIB", 128), 256)) * 1024 * 1024
IP_BACKUP_STAGE_BYTES = max(64, min(env_int("DBMS_IP_BACKUP_STAGE_MIB", 1024), 4096)) * 1024 * 1024
# Expensive searches share nonblocking DB advisory slots across web processes.
IP_SEARCH_CONCURRENT = max(1, min(env_int("DBMS_IP_SEARCH_CONCURRENT", 4), 8))
IP_SEARCH_PER_USER = max(1, min(env_int("DBMS_IP_SEARCH_PER_USER", 2), IP_SEARCH_CONCURRENT))
IP_SEARCH_TIMEOUT_SECONDS = max(15, min(env_int("DBMS_IP_SEARCH_TIMEOUT_SECONDS", 90), 300))
IP_SUGGEST_TIMEOUT_SECONDS = max(2, min(env_int("DBMS_IP_SUGGEST_TIMEOUT_SECONDS", 15), 60))
SLOW_DEVICES = env_flag("DBMS_SLOW_DEVICES")          # more patient CLI handling for old switches
# ---- patient backups (docs/architecture/BACKUP_RELIABILITY.md) ----
# Reading a configuration: keep waiting while the device sends data; give up only after it was SILENT for
# COMMAND_IDLE_SECONDS, or when one device took longer than the COMMAND_TIMEOUT ceiling.
COMMAND_IDLE_SECONDS = max(15, min(env_int("DBMS_COMMAND_IDLE_SECONDS", 180), 3600))
COMMAND_TIMEOUT = max(60, min(env_int("DBMS_COMMAND_TIMEOUT", 3600), 4 * 3600))
try:                                                  # seconds between two new SSH logins (0 = no pacing)
    LOGIN_SPACING = max(0.0, min(float(os.environ.get("DBMS_LOGIN_SPACING", "0.5")), 10.0))
except ValueError:
    LOGIN_SPACING = 0.5
RETRY_PASS = env_flag("DBMS_RETRY_PASS", True)        # second pass inside a job for temporary failures
RETRY_COOLDOWN = max(0, min(env_int("DBMS_RETRY_COOLDOWN", 60), 3600))
RETRY_PASS_WORKERS = max(1, min(env_int("DBMS_RETRY_PASS_WORKERS", 3), 10))
RETRY_MAX_DAYS = max(1, min(env_int("DBMS_RETRY_MAX_DAYS", 7), 90))   # how long an offline device is waited for
# rejected logins per username in one job, as long as it logged in nowhere; then it is not used again in that job,
# so a wrong saved password cannot lock a shared AAA / RADIUS account (domain/backups/login_guard.py)
AUTH_REJECT_LIMIT = max(1, min(env_int("DBMS_AUTH_REJECT_LIMIT", 3), 20))
# a configuration smaller than this percent of the last saved one is not saved (domain/backups/config_guard.py);
# 0 = off. Only an explicit, audited administrator approval can waive this check for one job.
SHRINK_GUARD_PERCENT = max(0, min(env_int("DBMS_SHRINK_GUARD_PERCENT", 50), 95))

# ---------- security switches (all default to the safe choice) ----------
# First administrator can only be created from the server PC itself (or with `createsuperuser`).
SETUP_FROM_ANYWHERE = env_flag("DBMS_SETUP_FROM_ANYWHERE")
# 0 (default) = saved device passwords are never sent to a browser. Set 1 only if admin reveal is required.
REVEAL_SAVED_PASSWORDS = env_flag("DBMS_REVEAL_PASSWORDS", False)
# Optional allow-list of management networks (comma-separated, e.g. 10.0.0.0/8,198.51.100.0/24).
# When set, SSH and ping go only to addresses inside it. Unset = any ordinary address (see core/netguard.py).
# No hand-maintained CIDRs are needed on an inventory-managed installation.
ALLOWED_DEVICE_NETWORKS = env_list("DBMS_ALLOWED_NETWORKS") or ["inventory"]
DEVICE_INVENTORY_LOOKUP = "infrastructure.devices.queries.inventory_destinations"
# Recheck offline scheduled devices every 60 seconds by default (minimum 60 seconds).
RECONNECT_RETRY_SECONDS = max(60, min(env_int("DBMS_RECONNECT_RETRY_SECONDS", 60), 86400))
# 1 = remember each device's SSH host key on first contact and refuse a changed key (detects MITM).
SSH_HOSTKEY_CHECK = os.environ.get("DBMS_SSH_HOSTKEY_CHECK", "1").strip().lower() not in ("0", "false", "off", "no")
# compat preserves first contact for new endpoints. verified requires independent enrollment.
SSH_ENROLLMENT = os.environ.get("DBMS_SSH_ENROLLMENT", "compat").strip().lower()
SSH_KNOWN_HOSTS = DATA_DIR / "known_hosts"

# ---------- logging ----------
_LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
if _LOG_LEVEL not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
    _LOG_LEVEL = "INFO"

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"plain": {"format": "%(asctime)s %(levelname)-7s %(name)s: %(message)s"}},
    # a database that cannot be reached: one short line (at most every 5 min), not a traceback per request
    "filters": {"database_down": {"()": "infrastructure.shared.log_filters.DatabaseDownFilter"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain", "filters": ["database_down"]}},
    "root": {"handlers": ["console"], "level": _LOG_LEVEL},
}

# Optional SMTP settings for backup failure notifications; unset means Django defaults.
EMAIL_HOST = os.environ.get("DBMS_EMAIL_HOST", "localhost")
EMAIL_PORT = env_int("DBMS_EMAIL_PORT", 25)
EMAIL_HOST_USER = os.environ.get("DBMS_EMAIL_USER", "")
EMAIL_HOST_PASSWORD = os.environ.get("DBMS_EMAIL_PASSWORD", "")
EMAIL_USE_TLS = env_flag("DBMS_EMAIL_USE_TLS")
EMAIL_USE_SSL = env_flag("DBMS_EMAIL_USE_SSL")
EMAIL_TIMEOUT = env_int("DBMS_EMAIL_TIMEOUT", 5)
DEFAULT_FROM_EMAIL = os.environ.get("DBMS_EMAIL_FROM", EMAIL_HOST_USER or "dbms@localhost")
