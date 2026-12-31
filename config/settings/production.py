"""Production settings (the default).

Enforces production-grade defaults on top of base.py while keeping server-specific values in .env.
"""
from .base import ALLOWED_HOSTS, MIDDLEWARE

DEBUG = False
WHITENOISE_AUTOREFRESH = False
WHITENOISE_MAX_AGE = 365 * 24 * 60 * 60

# Mitigate BREACH compression side-channel attacks on HTTPS responses containing CSRF tokens or secrets.
MIDDLEWARE = [m for m in MIDDLEWARE if m != "django.middleware.gzip.GZipMiddleware"]

# Prevent hung SMTP servers from stalling connections or alert threads, while honoring DBMS_EMAIL_TIMEOUT.
from .base import EMAIL_TIMEOUT as _BASE_EMAIL_TIMEOUT
EMAIL_TIMEOUT = max(1, min(int(_BASE_EMAIL_TIMEOUT or 5), 60))

if "*" in ALLOWED_HOSTS:
    raise ValueError("Wildcard '*' in DJANGO_ALLOWED_HOSTS is forbidden in production.")
