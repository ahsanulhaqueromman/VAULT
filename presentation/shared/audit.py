"""record_audit(request, action, target, detail): the views' one call to the audit trail.

The request says who and from where - the signed-in user and the connection's own address (REMOTE_ADDR
only: forwarded headers can be typed by the client unless a trusted proxy is configured). The rules and the
store are the audit feature's (application/audit/use_cases.py)."""
from config import container


def record_audit(request, action, target="", detail=""):
    user = getattr(request, "user", None)
    container.audit().record(getattr(user, "username", "") or "", action, target, detail,
                             remote_addr=request.META.get("REMOTE_ADDR"))
