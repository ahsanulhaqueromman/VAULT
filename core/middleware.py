"""Security headers for every response.

This is a private operations panel: nothing may be indexed by search engines, embedded in other sites,
cached by browsers / proxies, or opened by another origin. See also robots.txt (core/views.py) and the
`ident=""` waitress option in core/management/commands/serve.py (no "Server: waitress" header).
"""
import time

from django.conf import settings
from django.contrib.auth import logout
from django.http import JsonResponse
from django.shortcuts import redirect, resolve_url

from domain.accounts.rules import (
    DEFAULT_REMEMBER_DAYS, SESSION_ABSOLUTE_MAX_SECONDS, idle_expired, remembered_session_allowed, session_expired,
)

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; "
       "connect-src 'self'; font-src 'self'; manifest-src 'self'; worker-src 'none'")

PERMISSIONS = ("camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), "
               "hid=(), midi=(), magnetometer=(), gyroscope=(), accelerometer=(), display-capture=(), "
               "browsing-topics=()")


class ActiveUserMiddleware:
    """Fail-closed session guard: immediately revoke sessions for disabled users or expired absolute lifetimes."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            if not user.is_active:
                logout(request)
                if request.path.startswith("/api/"):
                    return JsonResponse({"error": "Account is disabled"}, status=401)
                return redirect(settings.LOGIN_URL)
            remember = bool(request.session.get("_remember"))
            remember_days = getattr(settings, "SESSION_REMEMBER_DAYS", DEFAULT_REMEMBER_DAYS)
            standard_max = getattr(settings, "SESSION_ABSOLUTE_MAX_SECONDS", SESSION_ABSOLUTE_MAX_SECONDS)
            now = int(time.time())
            created_at = request.session.get("_created_at")
            if created_at is None:
                request.session["_created_at"] = now
            last_activity = request.session.setdefault("_last_activity", request.session.get("_last_seen") or created_at or now)
            # Reject pre-upgrade remembered sessions when the current role is privileged.
            if ((remember and not remembered_session_allowed(user.role))
                    or idle_expired(last_activity, now, remember, settings.SESSION_MINUTES * 60)
                    or session_expired(created_at, now, remember, remember_days=remember_days,
                                       standard_max_seconds=standard_max)):
                logout(request)
                if request.path.startswith("/api/"):
                    return JsonResponse({"error": "Session expired. Please sign in again."}, status=401)
                return redirect(f"{resolve_url(settings.LOGIN_URL)}?reason=idle")
            if not remember and (
                (request.path == "/api/me" and request.headers.get("X-Vault-Activity") == "1")
                or (not request.path.startswith("/api/") and request.headers.get("Sec-Fetch-Mode") == "navigate")
            ):
                request.session["_last_activity"] = now
            if now - int(request.session.get("_last_seen") or 0) >= 60:
                request.session["_last_seen"] = now
        return self.get_response(request)


class SecurityHeadersMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        h = response.headers
        h["X-Permitted-Cross-Domain-Policies"] = "none"
        h["Permissions-Policy"] = PERMISSIONS
        h["Content-Security-Policy"] = CSP
        h["X-Robots-Tag"] = "noindex, nofollow, noarchive, nosnippet, noimageindex"   # never in search results
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        h["Cache-Control"] = "no-store, no-cache, must-revalidate, private"     # static files are served earlier by WhiteNoise
        h["Pragma"] = "no-cache"
        h.pop("Server", None)
        return response
