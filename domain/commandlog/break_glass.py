"""Break-glass logins: someone logged in to a device WITHOUT going through RADIUS. Pure rules, no I/O.

Every login a device writes to syslog (a CommandEvent of kind "login") should have a RADIUS Access-Accept for the
same user on the same device a moment before it. A login without one used a local account on the device: the
emergency ("break-glass") account when RADIUS was down, or someone who knows a local password and bypasses
RADIUS, its per-user device limits and its audit. Either way an administrator should know.

Only devices that log in through RADIUS are checked: a device with no Access-Accept at all in RADIUS_SEEN
(one that is not set up for RADIUS, or whose logins radpostauth does not record) would raise an alarm for every
login.
"""
from datetime import timedelta

WINDOW = timedelta(minutes=5)      # Access-Accept and the syslog login are this close (clocks, slow logins)
SETTLE = timedelta(minutes=2)      # a login is checked once it is this old (the Accept is surely written)
LOOK_BACK = timedelta(hours=2)     # logins checked on every run: a restart within this long misses none
RADIUS_SEEN = timedelta(days=30)   # a device "uses RADIUS" when it had an Access-Accept within this long


def unmatched(logins, accepts, window=WINDOW):
    """The syslog logins with no Access-Accept for the same user (ignoring case) on the same device within
    `window` either side.
    logins: [{"id", "username", "device_ip", "at", ...}]; accepts: [(username, device address, time)]."""
    seen = {}
    for user, ip, t in accepts:
        seen.setdefault(((user or "").casefold(), ip), []).append(t)
    out = []
    for login in logins:
        times = seen.get(((login["username"] or "").casefold(), login["device_ip"]), ())
        if not any(abs(t - login["at"]) <= window for t in times):
            out.append(login)
    return out


def notice(rows):
    """The top-bar notification card for the open break-glass logins (None when there are none)."""
    if not rows:
        return None
    devices = sorted({r.get("name") or r["device_ip"] for r in rows})
    users = sorted({r["username"] for r in rows})
    shown = ", ".join(devices[:5]) + (f" and {len(devices) - 5} more" if len(devices) > 5 else "")
    return {"key": "break-glass", "severity": "critical", "icon": "lock", "page": "dashboard", "count": len(rows),
            "title": f"Login without RADIUS on {len(devices)} device{'s' if len(devices) != 1 else ''}",
            "detail": f"{shown}; account{'s' if len(users) != 1 else ''}: {', '.join(users[:5])}"}
