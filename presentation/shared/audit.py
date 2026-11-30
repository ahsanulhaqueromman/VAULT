"""record_audit(request, action, target, detail): the views' one call to the audit trail.

The request says who and from where - the signed-in user and the visitor's real address (client_ip: the
local nginx's X-Forwarded-For, never one typed by a remote client). The rules and the store are the audit
feature's (application/audit/use_cases.py)."""
from config import container
from presentation.shared.client_ip import client_ip


def record_audit(request, action, target="", detail=""):
    user = getattr(request, "user", None)
    container.audit().record(getattr(user, "username", "") or "", action, target, detail,
                             remote_addr=client_ip(request) or None)
