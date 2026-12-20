"""Session Log - rules around the sessions (sessions.py builds them): the periods the page can show, which syslog
senders are allowed, when the receiver counts as running, and which syslog line gives an Authentication Audit
row its From address. Pure Python."""
import ipaddress
from datetime import timedelta

WINDOWS = (24, 24 * 7, 24 * 30, 24 * 90, 24 * 365)   # hours the page can cover (= core.period.PRESETS)
HEARTBEAT_SECONDS = 30                   # the receiver writes its heartbeat this often
REJECTED_FOR = timedelta(hours=24)       # refused messages are reported this long after the newest one
MAX_EVENTS = 20000                       # newest events read per sessions request
LOOK_BACK = timedelta(hours=24)          # a session still going at the start of the period: its login is looked
                                         # for this far back, so it shows when it began (not "Before period")
FROM_BEFORE = timedelta(minutes=2)       # a device's syslog login line may arrive a little before the RADIUS row
FROM_AFTER = timedelta(minutes=10)       # ... or only its first command, some minutes after the login


def window(hours):
    """The period in hours: one of WINDOWS, else 24."""
    return hours if hours in WINDOWS else 24


def user_source(value):
    """The address the user came from, as the device logged it; "" for a masked one ("***")."""
    value = value or ""
    return "" if set(value) <= {"*", " "} else value


# ---------- who may send syslog ----------
def parse_allowed(addresses):
    """[(address or network, vendor)] from NAS Clients -> ({ip: vendor}, [(network, vendor)]). Bad entries and
    0.0.0.0/0 are skipped: only listed devices may send."""
    exact, networks = {}, []
    for address, vendor in addresses:
        try:
            net = ipaddress.ip_network(address, strict=False)
        except ValueError:
            continue
        if net.num_addresses == 1:
            exact[str(net.network_address)] = vendor
        elif net.prefixlen:
            networks.append((net, vendor))
    return exact, networks


def is_single_ip(value):
    """True for one IPv4 or IPv6 address (not a network) - a NAS Clients entry RADIUS logins can be read for."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_allowed(ip, exact, networks):
    """True when `ip` is on NAS Clients, as an address or inside a network."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return ip in exact or str(addr) in exact or any(addr.version == net.version and addr in net for net, _ in networks)


# ---------- the receiver ----------
def receiver_view(state, now, allowed):
    """What the page shows about the syslog receiver. state: the stored row as a dict (None = never ran);
    allowed(ip) -> bool says whether an address is on NAS Clients now.
    The note "messages were ignored" is only for a recent problem: not after a quiet day, and not once the
    sender has been added to NAS Clients (its later messages are accepted)."""
    if not state:
        return {"running": False, "seen": False, "port": None, "rejected": 0, "rejected_last_ip": "", "dropped": 0}
    beat = state.get("heartbeat")
    alive = bool(beat and now - beat < timedelta(seconds=HEARTBEAT_SECONDS * 3))
    rejected, at, last_ip = state.get("rejected", 0), state.get("rejected_at"), state.get("rejected_last_ip", "")
    if not at or now - at > REJECTED_FOR or (last_ip and allowed(last_ip)):
        rejected = 0
    return {"running": alive, "seen": True, "port": state.get("port"), "heartbeat": beat, "rejected": rejected,
            "rejected_last_ip": last_ip if rejected else "", "rejected_at": at if rejected else None,
            "dropped": state.get("dropped", 0)}


# ---------- Authentication Audit: From ----------
def login_source(row, candidates):
    """The address a RADIUS login came from, out of that device's syslog: candidates are (time, address, kind)
    of the same user on the same device; kind is the event kind ("login", "login-failed", "command", ...) or,
    from older callers, True for a login line. Within FROM_BEFORE / FROM_AFTER of the login:
    - a rejected login (reply Access-Reject) only takes a refused-login line: commands near it belong to another
      session, which may come from somewhere else;
    - an accepted one never takes a refused-login line: a login line first, then the closest in time.
    None when nothing fits."""
    rejected = "reject" in str(row.get("reply", "")).lower()
    best = None
    for t, src, kind in candidates:
        kind = kind if isinstance(kind, str) else ("login" if kind else "command")
        if not (row["authdate"] - FROM_BEFORE <= t <= row["authdate"] + FROM_AFTER):
            continue
        if rejected != (kind == "login-failed"):
            continue
        rank = (kind != "login" and not rejected, abs((t - row["authdate"]).total_seconds()))
        if best is None or rank < best[0]:
            best = (rank, src)
    return best[1] if best else None
