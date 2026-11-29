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
    """Accounting Stops -> [(username, device address, stop time)], each on the device the user logged in to.

    stops: (username, nas_ip, session start, stop time, Calling-Station-Id) from radacct.
    logins: (username, device address, login time, user's address or "") from radpostauth.
    devices: the device addresses the Session Log shows.
    A stop reported under one of those addresses stays there. Any other (the private NAS-IP-Address of a device
    behind NAT) moves to the login of the same user that started within SAME_LOGIN of the accounting session,
    from the same address when both rows know it - the closest one. A stop that matches no login is dropped:
    it is another device's, not one the Session Log shows."""
    by_user = {}
    for user, device, t, source in logins:
        by_user.setdefault(user, []).append((t, device, source or ""))
    window = SAME_LOGIN.total_seconds()
    out = []
    for user, nas_ip, start, stop, calling in stops:
        if nas_ip in devices:
            out.append((user, nas_ip, stop))
            continue
        if start is None:
            continue
        source = user_address(calling)
        best = None
        for t, device, login_source in by_user.get(user, ()):
            if source and login_source and source != login_source:
                continue
            gap = abs((t - start).total_seconds())
            if gap <= window and (best is None or gap < best[0]):
                best = (gap, device)
        if best:
            out.append((user, best[1], stop))
    return out
