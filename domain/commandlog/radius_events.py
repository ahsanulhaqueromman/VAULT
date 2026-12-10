"""RADIUS rows -> Session Log events. Pure rules, no database.

A device behind NAT (a MikroTik on a private network, for one) sends its RADIUS packets from its public address -
the address on NAS Clients, which radpostauth records for the login - but writes its private address into
NAS-IP-Address, which radacct records for the accounting Start / Stop. The logout of such a session is found by
matching the accounting session to the login it belongs to: same user, started at the same moment, from the same
address.
"""
import ipaddress
from datetime import timedelta

SAME_LOGIN = timedelta(minutes=2)   # the accounting Start follows the Access-Accept within this long
OPEN_FRESH = timedelta(hours=12)    # an accounting session still open, heard from this recently: the user is on
INTERIM_GRACE = timedelta(minutes=10)   # a device that sends Interim-Updates: missing three of them ends the session


def user_address(calling_station_id):
    """Calling-Station-Id -> the address the user came from, or "" when it is not an IP address (a MAC address,
    "async", a tty name: devices fill it differently)."""
    value = (calling_station_id or "").strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ""


def place_stops(stops, logins, devices):
    """Accounting Stops -> [(username, device address, stop time, session start or None)], each on the device
    the user logged in to. The session start tells which login the Stop ends (see domain/commandlog/sessions.py).

    stops: (username, nas_ip, session start, stop time, Calling-Station-Id) from radacct.
    logins: (username, device address, login time, user's address or "") from radpostauth.
    devices: the device addresses the Session Log shows.
    A stop reported under one of those addresses stays there. Any other (the private NAS-IP-Address of a device
    behind NAT) moves to the login of the same user that started within SAME_LOGIN of the accounting session,
    from the same address when both rows know it - the closest one. A stop that matches no login is dropped:
    it is another device's, not one the Session Log shows."""
    by_user = {}
    for user, device, t, source in logins:
        by_user.setdefault(user.casefold(), []).append((t, device, source or ""))
    window = SAME_LOGIN.total_seconds()
    out = []
    for user, nas_ip, start, stop, calling in stops:
        if nas_ip in devices:
            out.append((user, nas_ip, stop, start))
            continue
        if start is None:
            continue
        source = user_address(calling)
        best = None
        for t, device, login_source in by_user.get(user.casefold(), ()):
            if source and login_source and source != login_source:
                continue
            gap = abs((t - start).total_seconds())
            if gap <= window and (best is None or gap < best[0]):
                best = (gap, device)
        if best:
            out.append((user, best[1], stop, start))
    return out


def login_of(started, login_times):
    """Which of `login_times` an accounting session that began at `started` belongs to: the index of the closest
    one within SAME_LOGIN, else None (also when the start is unknown)."""
    if started is None:
        return None
    gaps = [(abs((t - started).total_seconds()), i) for i, t in enumerate(login_times)]
    gaps = [g for g in gaps if g[0] <= SAME_LOGIN.total_seconds()]
    return min(gaps)[1] if gaps else None


def still_open(seen, interval, now):
    """Whether an accounting session with no Stop still counts as Active. `seen`: its last word (Interim-Update,
    else the Start); `interval`: the Acct-Interim-Interval in seconds the device reported, or None / 0.
    A device that sends Interim-Updates and has missed three of them (at least INTERIM_GRACE) lost its Stop:
    the session is over, not 12 hours later. Without interim updates only OPEN_FRESH can tell."""
    if seen is None:
        return False
    try:
        interval = int(interval or 0)
    except (TypeError, ValueError):
        interval = 0
    limit = max(timedelta(seconds=3 * interval), INTERIM_GRACE) if interval > 0 else OPEN_FRESH
    return now - seen <= limit
