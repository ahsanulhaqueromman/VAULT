"""Accounts - HTTP layer: sign-in / setup pages and the /api/me and /api/users endpoints.

Views read the request, call the account use cases (config.container.accounts()), record the audit entry
and answer. Signing a browser in is done with the WebSessions adapter (config.container.web_sessions()).
"""
import time

from django.contrib.auth import logout
from django.conf import settings
from django.http import HttpResponseForbidden, JsonResponse
from django.shortcuts import redirect, render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from config import container
from presentation.shared.audit import record_audit
from presentation.shared.client_ip import client_ip
from core.api import ApiError, actor_of, api
from core.utils import parse_json
from domain.accounts.rules import KNOWN_BROWSER_DAYS, LOCK_SECONDS, remembered_session_allowed
from domain.shared.errors import Conflict



# Notices above the sign-in form, chosen by /login?reason=... (set by the app when it signs you out).
NOTICES = {
    "idle": "You were signed out after a period of inactivity. Sign in again to continue.",
    "signed-out": "You have signed out. Sign in again whenever you are ready.",
}


def _auth_page(request, **ctx):
    ctx.setdefault("notice", NOTICES.get(request.GET.get("reason", ""), ""))
    ctx.setdefault("next", _safe_next(request))
    ctx.setdefault("idle_minutes", settings.SESSION_MINUTES)
    ctx.setdefault("remember_days", settings.SESSION_REMEMBER_DAYS)
    return render(request, "accounts/auth.html", ctx)


def _safe_next(request):
    """The page to open after signing in (?next=/devices), only if it is a path on this site."""
    target = request.POST.get("next") or request.GET.get("next") or ""
    if target and url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()},
                                                  require_https=request.is_secure()) and target.startswith("/"):
        return target
    return ""


def _is_local(request):
    """Only accept setup from a browser opened directly on the server.

    A reverse proxy on the same machine makes REMOTE_ADDR look like localhost for
    every remote visitor. Reject any request carrying proxy forwarding headers and
    validate the Host header so a public proxied request cannot claim it is local.
    """
    import ipaddress
    from urllib.parse import urlsplit

    if any(request.META.get(h) for h in ("HTTP_X_FORWARDED_FOR", "HTTP_X_REAL_IP",
                                         "HTTP_FORWARDED", "HTTP_X_FORWARDED_HOST")):
        return False
    try:
        remote = ipaddress.ip_address(request.META.get("REMOTE_ADDR", ""))
        host = (urlsplit("//" + (request.get_host() or "")).hostname or "").lower()
    except (ValueError, TypeError):
        return False
    return remote.is_loopback and host in ("localhost", "127.0.0.1", "::1")


def setup(request):
    """Page: create the first administrator (only while there are no users).

    Security: until the first administrator exists, whoever opens this page owns the system. So it is
    only served to the server PC itself (http://127.0.0.1:8000/setup) unless DBMS_SETUP_FROM_ANYWHERE=1.
    """
    if not container.accounts().needs_setup():
        return redirect("login")
    if not settings.SETUP_FROM_ANYWHERE and not _is_local(request):
        return HttpResponseForbidden("First-time setup is only available on the VAULT server. "
                                     "Ask your administrator to create the first account there.")
    error, username = "", ""
    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")
        try:
            user, error = container.accounts().create_first_admin(username, password, request.POST.get("confirm", ""))
        except Conflict:
            return redirect("login")
        if user is None and not error:                         # someone finished setup in the meantime
            return redirect("login")
        if user is not None:
            if not container.web_sessions().sign_in(request, user.id, password):
                return redirect("login")
            request.session["_created_at"] = request.session["_last_activity"] = int(time.time())
            record_audit(request, "setup.first_admin", username, "First administrator created")
            return redirect("/")
    return _auth_page(request, title="Create administrator", setup=True, button="Create account",
                      sub="First-time setup. This account can manage everything.", error=error,
                      username=username)


def _browser(request):
    """'Chrome on Windows' from the User-Agent, for the sign-in history (best effort, never raises)."""
    ua = (request.META.get("HTTP_USER_AGENT") or "")[:400]
    browser = next((name for key, name in (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"),
                                           ("Chrome/", "Chrome"), ("Safari/", "Safari")) if key in ua), "")
    system = next((name for key, name in (("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iPhone"),
                                          ("iPad", "iPad"), ("Mac OS", "macOS"), ("Linux", "Linux")) if key in ua), "")
    if browser and system:
        return f"{browser} on {system}"
    return browser or system or (ua[:60] if ua else "Unknown browser")


KNOWN_COOKIE, KNOWN_SALT = "vault_known", "vault.accounts.known-browser"


def _known_browser(request, username):
    """True when this browser signed in as this username before (a cookie signed with the server's key,
    so it cannot be made up). Such a browser is not stopped by a block of its whole address."""
    from django.core import signing
    raw = request.COOKIES.get(KNOWN_COOKIE)
    if not raw or not username:
        return False
    try:
        name = signing.loads(raw, salt=KNOWN_SALT, max_age=KNOWN_BROWSER_DAYS * 86400)
    except signing.BadSignature:                     # also expired
        return False
    return isinstance(name, str) and name == username.strip().lower()


def _remember_browser(response, username):
    from django.core import signing
    response.set_cookie(KNOWN_COOKIE, signing.dumps(username.lower(), salt=KNOWN_SALT),
                        max_age=KNOWN_BROWSER_DAYS * 86400, path="/login", httponly=True,
                        secure=settings.SESSION_COOKIE_SECURE, samesite="Lax")
    return response


def login_view(request):
    """Page: sign in. 4 wrong passwords from one address block that address for 5 minutes, except for
    browsers that signed in as the same user before (_known_browser)."""
    if container.accounts().needs_setup():
        return redirect("setup")
    if request.user.is_authenticated and request.user.is_active:
        return redirect(_safe_next(request) or "/")
    error, username = "", ""
    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")
        ip = client_ip(request)
        known = _known_browser(request, username)
        user, outcome = container.accounts().sign_in(ip, username, password, known)
        if outcome == "locked":
            error = (f"Too many failed sign-in attempts. For your security, sign-in is paused for "
                     f"{LOCK_SECONDS // 60} minutes. Try again later.")
        else:
            if outcome == "ok" and container.web_sessions().sign_in(request, user.id, password):
                requested_remember = str(request.POST.get("remember") or "").strip().lower() in ("1", "true", "on", "yes")
                remember = requested_remember and remembered_session_allowed(request.user.role)
                now_ts = int(time.time())
                request.session["_created_at"] = now_ts
                request.session["_last_seen"] = request.session["_last_activity"] = now_ts
                request.session["_remember"] = remember
                # Only viewers can keep a multi-day cookie; privileged roles use the idle and absolute limits.
                request.session.set_expiry(settings.SESSION_REMEMBER_SECONDS if remember else 0)
                record_audit(request, "login.success", user.username, f"Signed in · {_browser(request)}")
                return _remember_browser(redirect(_safe_next(request) or "/"), user.username)
            if outcome == "ok":
                record_audit(request, "login.failed", user.username, "Credentials changed during sign-in")
            elif outcome == "disabled":
                record_audit(request, "login.failed", user.username, f"Account is disabled · {_browser(request)}")
            else:
                record_audit(request, "login.failed", username[:100],
                             f"{'Wrong password' if user else 'Unknown username'} · {_browser(request)}")
            error = "The username or password is incorrect. Check both and try again."
    return _auth_page(request, title="Sign in", setup=False, button="Sign in",
                      sub="Use your VAULT account to manage network configuration backups.", error=error,
                      username=username)


@require_POST
def logout_view(request):
    """API: end the session (works for every role)."""
    if request.user.is_authenticated:
        idle = request.headers.get("X-Requested-With") == "XMLHttpRequest" and request.GET.get("reason") == "idle"
        record_audit(request, "logout", request.user.username,
                     f"{'Signed out after inactivity' if idle else 'Signed out'} · {_browser(request)}")
    logout(request)
    return JsonResponse({"ok": True})


# ---------- API ----------
@api(GET="viewer")
def me(request):
    u = request.user
    return JsonResponse({"id": u.id, "username": u.username, "role": u.role})


@api(POST="viewer")
def change_my_password(request):
    """Change your own password; the user's other sessions are signed out."""
    data = parse_json(request)
    container.accounts().change_own_password(actor_of(request), data.get("current"), data.get("new"))
    record_audit(request, "password.change", request.user.username, "Own password changed")
    if not container.web_sessions().keep_after_password_change(request, data.get("new")):
        return JsonResponse({"error": "Credentials changed. Please sign in again."}, status=401)
    return JsonResponse({"ok": True})


@api(GET="admin", POST="admin")
def users(request):
    if request.method == "GET":
        return JsonResponse(container.accounts().user_rows(), safe=False)
    data = parse_json(request)
    raw_user = data.get("username")
    if not isinstance(raw_user, str):
        raise ApiError(400, "Username must be text")
    username, role = raw_user.strip(), data.get("role", "viewer")
    active = data.get("active", True)
    if not isinstance(active, bool):
        raise ApiError(400, "Account active state must be true or false")
    container.accounts().create_user(username, data.get("password", ""), role, is_active=active)
    record_audit(request, "user.create", username, f"role={role}; active={active}")
    return JsonResponse({"ok": True})


@api(GET="admin")
def signins(request):
    """Sign-in history for User Management: successful and failed sign-ins and sign-outs, newest first.
    ?account= (exact username), ?result=Signed in|Failed|Signed out, ?q= (account, IP or browser), ?limit= (max 2000)."""
    import ipaddress
    try:
        limit = min(max(int(request.GET.get("limit", "500")), 1), 2000)
    except ValueError:
        raise ApiError(400, "limit must be a number")
    rows = container.accounts().signin_history((request.GET.get("account") or "").strip(),
                                               request.GET.get("result") or "", (request.GET.get("q") or "").strip()[:100], limit)

    def loopback(a):
        try:
            return ipaddress.ip_address(a).is_loopback
        except ValueError:
            return False
    return JsonResponse({
        "rows": rows,
        "summary": container.accounts().signin_summary(),
        "ip_diag": _ip_diagnosis(request, loopback),       # why addresses may show 127.0.0.1, with the fix
    })


def _ip_diagnosis(request, loopback):
    """Why sign-ins may show 127.0.0.1, judged from THIS request (it came through the same path):
    ""                 the real address is visible - nothing to fix
    "setting_off"      DBMS_BEHIND_PROXY is not set, so the app does not trust nginx
    "header_missing"   the setting is on, but nginx does not send X-Forwarded-For
    "not_applied"      nginx sends the header, but the app was not started with `manage.py serve`
                       (or not restarted), so the header is not used"""
    remote = request.META.get("REMOTE_ADDR", "") or ""
    if not loopback(remote):
        return ""
    if not settings.BEHIND_PROXY:
        return "setting_off" if request.META.get("HTTP_X_FORWARDED_FOR") else ""
    if not request.META.get("HTTP_X_FORWARDED_FOR"):
        return "header_missing"
    return ""


@api(PUT="admin", DELETE="admin")
def user_detail(request, pk):
    if request.method == "PUT":
        data = parse_json(request)
        target = container.accounts().update_user(pk, actor_of(request), data)
        record_audit(request, "user.update", target.username,
                     f"role={target.role}; active={target.is_active}; password_changed={bool(data.get('password'))}")
    else:
        target = container.accounts().delete_user(pk, actor_of(request))
        record_audit(request, "user.delete", target.username, "User deleted")
    return JsonResponse({"ok": True})
