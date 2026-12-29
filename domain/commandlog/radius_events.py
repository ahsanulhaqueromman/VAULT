"""RADIUS rows -> Session Log events. Pure rules, no database.

A device behind NAT (a MikroTik on a private network, for one) sends its RADIUS packets from its public address -
the address on NAS Clients, which radpostauth records for the login - but writes its private address into
NAS-IP-Address, which radacct records for the accounting Start / Stop. The logout of such a session is found by
matching the accounting session to the login it belongs to: same user, started at the same moment, from the same
address.
"""
import ipaddress
from bisect import bisect_left, bisect_right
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


def nearest_login(started, login_times, *, before=None, window=SAME_LOGIN):
    """Index of the nearest timestamp in a sorted timeline, within the inclusive window.

    Exact ties prefer the earliest timestamp and first occurrence, as in login_of.
    A cutoff prevents a Stop from matching a login after the Stop occurred.
    """
    if started is None or not login_times:
        return None
    hi = bisect_right(login_times, before) if before is not None else len(login_times)
    pos = bisect_left(login_times, started, hi=hi)
    candidates = []
    if pos < hi:
        candidates.append(pos)
    if pos:
        candidates.append(bisect_left(login_times, login_times[pos - 1], hi=pos))
    if not candidates:
        return None
    best = min(candidates, key=lambda i: (abs(login_times[i] - started), i))
    return best if abs(login_times[best] - started) <= window else None


def place_stops(stops, logins, devices, *, with_source=False):
    """Place accounting Stops (or open accounting rows) on the device logged in to.

    stops: (username, nas_ip, session start, stop/last seen, Calling-Station-Id).
    logins: (username, device address, login time, user's address or "") from radpostauth.
    Known NAS addresses stay in place; NAT addresses need a matching login of the
    same account and compatible source. Index both the account and source timeline
    once: matching thousands of sessions from one account is O(n log n), not O(n²).
    With with_source=True, include the accounting source as a fifth field (or the
    matched login's source if that NAT accounting row did not name one).
    """
    records = {}
    for i, (user, device, t, source) in enumerate(logins):
        key = user.casefold()
        record = (t, i, device, source or "")
        records.setdefault((key, None), []).append(record)
        records.setdefault((key, source or ""), []).append(record)
    indexes = {}
    for key, rows in records.items():
        rows.sort()
        indexes[key] = ([r[0] for r in rows], rows)

    out = []
    for user, nas_ip, start, stop, calling in stops:
        source = user_address(calling)
        if nas_ip in devices:
            result = (user, nas_ip, stop, start)
            out.append((*result, source) if with_source else result)
            continue
        if start is None:
            continue
        key = user.casefold()
        best = None
        for src in (source, "") if source else (None,):
            times, rows = indexes.get((key, src), ((), ()))
            i = nearest_login(start, times, before=stop)
            if i is not None:
                t, order, device, login_source = rows[i]
                candidate = (abs(t - start), order, device, login_source)
                if best is None or candidate < best:
                    best = candidate
        if best:
            result = (user, best[2], stop, start)
            out.append((*result, source or best[3]) if with_source else result)
    return out


def login_of(started, login_times):
    """Closest login within SAME_LOGIN, including unsorted sequences (legacy API).

    Use nearest_login for a reusable sorted timeline instead of scanning each time.
    """
    if started is None:
        return None
    gaps = [(abs(t - started), i) for i, t in enumerate(login_times)]
    best = min(gaps, default=None)
    return best[1] if best is not None and best[0] <= SAME_LOGIN else None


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
