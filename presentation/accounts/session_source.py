"""Per-session browser source metadata; never used for authorization or session lifetime."""
from presentation.shared.client_ip import client_ip


def browser_label(request):
    """'Chrome on Windows' from the User-Agent, for the sign-in history (best effort, never raises)."""
    ua = (request.META.get("HTTP_USER_AGENT") or "")[:400]
    browser = next((name for key, name in (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"),
                                           ("Chrome/", "Chrome"), ("Safari/", "Safari")) if key in ua), "")
    system = next((name for key, name in (("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iPhone"),
                                          ("iPad", "iPad"), ("Mac OS", "macOS"), ("Linux", "Linux")) if key in ua), "")
    if browser and system:
        return f"{browser} on {system}"
    return browser or system or (ua[:60] if ua else "Unknown browser")


def record_source(request):
    source = {"ip": client_ip(request), "browser": browser_label(request)}
    if request.session.get("_session_source") != source:
        request.session["_session_source"] = source


class SessionSourceMiddleware:
    """Backfill existing sessions on their next authenticated request, after the session guard."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated and request.user.is_active:
            record_source(request)
        return self.get_response(request)
