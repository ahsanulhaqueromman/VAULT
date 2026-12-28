"""client_ip(request): the address a browser really came from, for the sign-in lockout and the audit trail.

A connection from another machine is used as it is: its X-Forwarded-For header is ignored, because anyone
can type it. A connection from this server itself (loopback) is the local nginx, which overwrites
X-Forwarded-For with the visitor's address (deploy/nginx/nginx-dbms.conf), so the last address in that
header is the real visitor. This holds with or without DBMS_BEHIND_PROXY=1: only a program on this server
can open a loopback connection, so a visitor cannot fake it.
"""
import ipaddress


def _ip(text):
    raw = (text or "").strip().split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(raw)
        return ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
    except ValueError:
        return None


def client_ip(request):
    remote = request.META.get("REMOTE_ADDR", "") or ""
    peer = _ip(remote)
    if peer is not None and peer.is_loopback:
        forwarded = (request.META.get("HTTP_X_FORWARDED_FOR") or "").split(",")[-1]
        if (visitor := _ip(forwarded)) is not None:
            return str(visitor)
    return str(peer) if peer is not None else remote


def is_loopback(address):
    """True for 127.0.0.1 / ::1: the server itself, or a proxy that did not pass the visitor's address."""
    ip = _ip(address)
    return ip is not None and ip.is_loopback
