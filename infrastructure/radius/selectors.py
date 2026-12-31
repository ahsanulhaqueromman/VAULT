"""RADIUS / AAA - read layer: RADIUS users, their devices, NAS clients, logins and admin events.

Reads the FreeRADIUS database (the `radius` connection, see repositories.py). Selectors never change data.
"""
import ipaddress
import logging
from datetime import timedelta

from domain.radius import rules
from domain.shared.errors import NotFound, Unavailable
from domain.audit.entities import AuditEntry
from domain.radius.entities import NasClient

from infrastructure.radius.models import ALL_DEVICES, NO_DEVICE, AuditLog, Nas, NasRole, RadCheck, RadUserGroup, UserDevice, UserGrant
from infrastructure.radius.repositories import DB

logger = logging.getLogger("dbms")
# Crypt-Password (SHA-512-crypt) is written now; SSHA2-256-Password is the older hash, still read and removed
# when a user's password is set again
PASSWORD_ATTRS = (
    "Crypt-Password", "SSHA2-256-Password", "NT-Password",
    "Cleartext-Password", "MD5-Password", "SMD5-Password",
    "SHA-Password", "SSHA-Password", "SHA2-256-Password",
    "SHA2-512-Password", "SSHA2-512-Password", "LM-Password",
)
# A deactivated user has this radcheck row: FreeRADIUS then refuses every login of the user (services.set_user_active)
DISABLED_ROW = {"attribute": "Auth-Type", "value": "Reject"}
REJECTED_KEEP = timedelta(hours=24)   # rejected logins are shown, and kept, for this long only (accepted ones follow Settings)


# ---- Recent device logins (Authentication Audit page) ----------------------------------------------
# FreeRADIUS's standard radpostauth table stores only username, reply and time - NOT the device the login
# came from. deploy/radius/enable_login_log.sh adds two columns (nasipaddress, nasidentifier) and makes
# FreeRADIUS fill them. Until it has run, logins are still listed, only without the device.
_LOGIN_COLS = {"at": None, "cols": set(), "offset": 0, "acct": set()}


is_single_ip = rules.is_single_ip


def user_devices(unrestricted=None, usernames=None):
    """{username: [ip, ...]}: the addresses FreeRADIUS lets each limited user log in on (dbms_user_nas)."""
    limits = {}
    rows = UserDevice.objects
    if usernames is not None:
        rows = rows.filter(username__in=usernames)
    for name, ip in rows.order_by("id").values_list("username", "nasname"):
        if ip == ALL_DEVICES:
            if unrestricted is not None:
                unrestricted.add(name)
            continue
        if ip != NO_DEVICE:
            limits.setdefault(name, []).append(ip)
        else:
            limits.setdefault(name, [])
    return limits


def user_grants(usernames=None):
    """{username: {"types": [...], "devices": [...]}}: what the administrator chose for each user."""
    grants = {}
    rows = UserGrant.objects
    if usernames is not None:
        rows = rows.filter(username__in=usernames)
    for name, kind, value in rows.order_by("id").values_list("username", "kind", "value"):
        g = grants.setdefault(name, {"types": [], "devices": []})
        g["types" if kind == UserGrant.TYPE else "devices"].append(value)
    return grants


def access_of(username, grants=None):
    """Selected grants only. Only an explicit wildcard in UserDevice grants all access."""
    grants = user_grants() if grants is None else grants
    if username in grants:
        return grants[username]
    # Older installations can have explicit per-address limits without UserGrant rows.
    devices = list(UserDevice.objects.filter(username=username).exclude(
        nasname__in=(ALL_DEVICES, NO_DEVICE)).values_list("nasname", flat=True))
    return {"types": [], "devices": devices}


def usernames_with_type_grants():
    return sorted(set(UserGrant.objects.filter(kind=UserGrant.TYPE).values_list("username", flat=True)))


def nas_by_role():
    """{role in lower case: [single-address device, ...]}; a device with no role set counts as "Other"."""
    roles = roles_by_nasname()
    out = {}
    for nasname in Nas.objects.values_list("nasname", flat=True):
        if is_single_ip(nasname):
            out.setdefault(roles.get(nasname, "Other").lower(), []).append(nasname)
    return out


def canonical_username(username):
    """Return the stored RadCheck username matching `username` (exact first, then case-insensitive), or None."""
    exact = RadCheck.objects.filter(username=username).values_list("username", flat=True).first()
    if exact is not None:
        return exact
    return (RadCheck.objects.filter(username__iexact=username)
            .order_by("id").values_list("username", flat=True).first())


def user_exists(username):
    return RadCheck.objects.filter(username__iexact=username).exists()


def paged_users(query, level, paging):
    from django.db.models import Count, OuterRef, Subquery, Value
    from django.db.models.functions import Coalesce, Lower

    group = RadUserGroup.objects.filter(username=OuterRef("username")).order_by("priority", "groupname")
    users = RadCheck.objects.filter(attribute__in=PASSWORD_ATTRS).annotate(
        access_level=Coalesce(Subquery(group.values("groupname")[:1]), Value("-")))
    levels = dict(users.values_list("access_level").annotate(n=Count("username", distinct=True)))
    disabled = RadCheck.objects.filter(**DISABLED_ROW).values("username")
    inactive = users.filter(username__in=disabled).values("username").distinct().count()
    if query:
        users = users.filter(username__icontains=query)
    if level and level != "ALL":
        users = users.filter(access_level=level)
    names = users.values_list("username", flat=True).order_by(Lower("username"), "username").distinct()
    window, meta = paging.window(names.count())
    meta.update(levels=levels, inactive=inactive, unfiltered=sum(levels.values()))
    return _user_rows(list(names[window]), paged=True), meta


def list_users(query=""):
    names = RadCheck.objects.filter(attribute__in=PASSWORD_ATTRS)
    if query:
        names = names.filter(username__icontains=query)
    names = sorted(set(names.values_list("username", flat=True)), key=str.lower)
    return _user_rows(names)


def _user_rows(names, *, paged=False):
    selected = names if paged else None
    memberships = RadUserGroup.objects.filter(username__in=names) if paged else RadUserGroup.objects
    groups = dict(memberships.order_by(
        "-priority", "-groupname").values_list("username", "groupname"))
    unrestricted = set()
    limits, grants = user_devices(unrestricted, selected), user_grants(selected)
    disabled = (set(RadCheck.objects.filter(username__in=names, **DISABLED_ROW).values_list("username", flat=True))
                if paged else disabled_users())
    out = []
    for n in names:
        access = grants.get(n) or {"types": [], "devices": limits.get(n, [])}
        if n in unrestricted:
            access = {"types": [], "devices": []}
        out.append({"username": n, "level": groups.get(n, "-"), "types": access["types"], "active": n not in disabled,
                    "devices": access["devices"],
                    "access_mode": ("all" if n in unrestricted else "restricted" if access["devices"] or access["types"] else "none"),
                    # every address the user can log in on right now (types expanded); [] with types = none yet
                    "effective": limits.get(n, [])})
    return out


def disabled_users():
    """The usernames that are deactivated (FreeRADIUS refuses them on every device)."""
    return set(RadCheck.objects.filter(**DISABLED_ROW).values_list("username", flat=True))


def deactivation_diagnostic(hours=24):
    try:
        return _deactivation_diagnostic(hours)
    except Exception:
        logger.warning("Could not check logins of deactivated RADIUS users", exc_info=True)
        return "unavailable", []


def _deactivation_diagnostic(hours=24):
    """Deactivated users FreeRADIUS still ACCEPTED after they were deactivated (last `hours`). Any row means the
    radcheck Auth-Type is not applied (an authorize { } that skips sql, or a module run after it that sets
    Auth-Type again): the deactivation does not work and the server must be checked."""
    from datetime import datetime, timedelta, timezone as dt_tz
    from django.db import connections
    from django.db.models import Max
    names = disabled_users()
    if not names:
        return "not_applicable", []
    _login_columns()                              # also reads the database clock offset
    lower_names = sorted({n.lower() for n in names})
    from django.db.models.functions import Lower
    off = (AuditLog.objects.annotate(target_lower=Lower("target"))
           .filter(action="user.disable", target_lower__in=lower_names)
           .order_by().values("target_lower").annotate(at=Max("created_at")))
    off = {r["target_lower"]: _db_clock(r["at"]) for r in off if r["at"]}
    if not off:
        return "unavailable", []
    cutoff = _db_clock(datetime.now(dt_tz.utc) - timedelta(hours=int(hours)))
    # Filter each login against its account's latest disable time before counting.
    sql = """
        SELECT p.username, MAX(p.authdate), COUNT(*)
        FROM radpostauth p
        JOIN unnest(%s::text[], %s::timestamp[]) AS disabled(name, since)
          ON LOWER(BTRIM(p.username)) = disabled.name
        WHERE p.reply = 'Access-Accept' AND p.authdate >= %s AND p.authdate >= disabled.since
        GROUP BY p.username
    """
    with connections[DB].cursor() as cur:
        cur.execute(sql, [list(off), list(off.values()), cutoff])
        rows = cur.fetchall()
    from django.utils import timezone as dj_tz
    local = lambda t: dj_tz.localtime(t) if getattr(t, "tzinfo", None) is not None else t
    status = "checked" if len(off) == len(lower_names) else "unavailable"
    return status, [
        {"username": u, "count": n,
         "last": local(t).strftime("%d %b %Y, %I:%M %p") if hasattr(t, "strftime") else str(t or "")}
        for u, t, n in rows
    ]


def roles_by_nasname():
    """{nasname: role} for every NAS client that has a network role set."""
    return dict(NasRole.objects.values_list("nasname", "role"))


def distinct_roles():
    """Device-group suggestions for the drop-down: the built-in list plus every custom group already typed."""
    return rules.role_choices(NasRole.objects.values_list("role", flat=True))


def canonical_role(role):
    """The existing spelling of a device group when there is one (compared without case)."""
    return rules.checked_role(role, distinct_roles())


def selectable_devices():
    """Devices for the "Selected switches" list. Network entries (10.0.0.0/24) cannot be picked one by one."""
    roles = roles_by_nasname()
    return [{"name": d.shortname, "ip": d.nasname, "single": is_single_ip(d.nasname),
             "role": roles.get(d.nasname, "Other")}
            for d in Nas.objects.order_by("shortname")]


def _login_columns():
    import threading
    import time
    from django.db import connections
    lock = globals().setdefault("_LOGIN_COLS_LOCK", threading.Lock())
    with lock:
        if _LOGIN_COLS["at"] is None or time.monotonic() - _LOGIN_COLS["at"] > 300:          # re-checked every 5 minutes (after running the script)
            conn = connections[DB]
            with conn.cursor() as cur:
                cols = {c.name.lower() for c in conn.introspection.get_table_description(cur, "radpostauth")}
                try:
                    acct = {c.name.lower() for c in conn.introspection.get_table_description(cur, "radacct")}
                except Exception:
                    acct = set()
                # The PostgreSQL schema stores authdate / acctstoptime as timestamp WITH time zone, and Django
                # runs every connection in UTC, so the offset is 0 unless a column was created without a time
                # zone: then LOCALTIMESTAMP (the server's own clock) minus UTC is the shift to undo.
                offset = 0
                try:
                    cur.execute("SELECT EXTRACT(EPOCH FROM (LOCALTIMESTAMP - (NOW() AT TIME ZONE 'UTC')))::int")
                    offset = int(cur.fetchone()[0] or 0)
                except Exception:
                    pass
            _LOGIN_COLS.update(at=time.monotonic(), cols=cols, offset=offset, acct=acct)
        return _LOGIN_COLS["cols"]


def device_namer(hostnames=None):
    """A function ip -> readable device name ("" when unknown), for labelling RADIUS logins.
    Looks in order: a NAS Clients entry for that exact address, a Device Inventory device with that address,
    `hostnames` ({ip: name}, e.g. the host name a device writes in its syslog messages), then a NAS Clients
    network entry (10.0.0.0/24) containing it - the smallest network wins.
    A NAS short name that is just the address again is skipped in favour of its description."""
    return _device_directory(hostnames)[0]


def _device_directory(hostnames=None):
    """Use one set of inventory and NAS labels for both display and audit search."""
    from infrastructure.devices import queries as devices

    def label(short, desc, nasname):
        short, desc = (short or "").strip(), (desc or "").strip()
        if short and short != nasname and not is_single_ip(short):
            return short
        return desc if desc and not is_single_ip(desc) else ""

    exact, networks = {}, []
    for nasname, short, desc in Nas.objects.values_list("nasname", "shortname", "description"):
        name = label(short, desc, nasname)
        if not name:
            continue
        nasname = (nasname or "").strip()
        if is_single_ip(nasname):
            exact[nasname] = name
        else:
            try:
                networks.append((ipaddress.ip_network(nasname, strict=False), name))
            except ValueError:
                pass
    inventory = devices.names_by_ip()
    networks.sort(key=lambda n: -n[0].prefixlen)
    cache = {}

    def name_of(ip):
        ip = (ip or "").strip()
        if not ip:
            return ""
        if ip not in cache:
            found = exact.get(ip) or inventory.get(ip, "") or (hostnames or {}).get(ip, "")
            if not found:
                try:
                    addr = ipaddress.ip_address(ip)
                    found = next((n for net, n in networks if addr.version == net.version and addr in net), "")
                except ValueError:
                    found = ""
            cache[ip] = found
        return cache[ip]

    def matching_ips(query):
        from django.db import connections
        matches = {ip for source in (exact, inventory) for ip, name in source.items()
                   if query in name.lower()}
        if any(query in label.lower() for _, label in networks):
            # Only inspect recorded addresses for a matching subnet, never enumerate
            # the subnet. The same resolver handles nested networks and exact overrides.
            with connections[DB].cursor() as cur:
                cur.execute("SELECT DISTINCT nasipaddress FROM radpostauth WHERE nasipaddress <> ''")
                matches.update(ip for (ip,) in cur if query in name_of(ip).lower())
        return sorted(matches)

    return name_of, matching_ips


def _db_clock(moment):
    """An aware datetime in the RADIUS database server's own clock (radpostauth.authdate is written in it)."""
    from datetime import timedelta, timezone as dt_tz
    return moment.astimezone(dt_tz.utc).replace(tzinfo=None) + timedelta(seconds=_LOGIN_COLS.get("offset", 0))


def report_logins(since, until, show_users):
    """Read raw logins and expired rejection counts in one consistent, minute-aligned snapshot."""
    from django.db import connections
    _login_columns()
    start, end = _db_clock(since), _db_clock(until)
    with connections[DB].cursor() as cursor:
        cursor.execute("""
            WITH accepted AS (
                SELECT username, count(*) AS n FROM radpostauth
                WHERE authdate >= %s AND authdate < %s AND reply = 'Access-Accept'
                GROUP BY username
            )
            SELECT coalesce(sum(n), 0)::bigint, count(*) FILTER (WHERE username <> ''),
                   ARRAY(SELECT username FROM accepted WHERE username <> '' ORDER BY username LIMIT %s),
                   (SELECT count(*) FROM radpostauth WHERE authdate >= %s AND authdate < %s
                    AND reply IS DISTINCT FROM 'Access-Accept') +
                   (SELECT coalesce(sum(attempts), 0)::bigint FROM radius_rejected_minute
                    WHERE minute >= %s AND minute < %s),
                   EXISTS(SELECT FROM radius_rejected_minute WHERE minute <= %s AND checkpoint)
            FROM accepted
        """, [start, end, 100 if show_users else 0, start, end, start, end, start])
        accepted, distinct, names, rejected, complete = cursor.fetchone()
    return {"accepted": accepted, "accepted_users": distinct, "names": names, "rejected": rejected,
            "total": accepted + rejected, "complete": complete}


def recent_logins(q="", limit=20000, since=None, until=None, result="", *, page=None, anchor=None):
    """Newest logins first: username, result, time and - when recorded - the device (IP, name).
    `q` matches the username, the device IP, or a device name from NAS Clients / Device Inventory;
    since / until (aware datetimes) limit it to a period; result "accept" / "reject" keeps only those logins
    (done in the query, so the newest `limit` are of that kind). Returns (rows, device_logging_enabled)."""
    from django.db import connections
    cols = _login_columns()
    has_ip, has_id, has_st = "nasipaddress" in cols, "nasidentifier" in cols, "calledstationid" in cols
    has_from = "callingstationid" in cols
    name_of, matching_ips = _device_directory()
    where, params = [], []
    q = (q or "").strip()[:64]
    if q:
        ql = q.lower()
        # ILIKE's escape character is "\": the text is matched literally, "_" and "%" are not wildcards.
        literal = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        parts, like = ["username ILIKE %s"], f"%{literal}%"
        params.append(like)
        if has_ip:
            parts.append("nasipaddress ILIKE %s")
            params.append(like)
            ips = matching_ips(ql)
            if ips:
                parts.append("nasipaddress = ANY(%s)")
                params.append(ips)
        if has_id:
            parts.append("nasidentifier ILIKE %s")
            params.append(like)
        if has_st:
            parts.append("calledstationid ILIKE %s")
            params.append(like)
        if has_from:
            parts.append("callingstationid ILIKE %s")
            params.append(like)
        where.append("(" + " OR ".join(parts) + ")")
    if result == "accept":
        where.append("reply ILIKE %s")
        params.append("%accept%")
    else:                                       # rejected ones only from the last 24 hours, even before the clean-up ran
        from datetime import datetime, timezone as _tz
        recent = _db_clock(datetime.now(_tz.utc) - REJECTED_KEEP)
        where.append("reply NOT ILIKE %s AND authdate >= %s" if result == "reject" else "(reply ILIKE %s OR authdate >= %s)")
        params += ["%accept%", recent]
    if since is not None:
        where.append("authdate >= %s")
        params.append(_db_clock(since))
    if until is not None:
        where.append("authdate < %s")
        params.append(_db_clock(until))
    # A page keeps a stable upper ID while browsing, so newer logins do not shift previous pages.
    if page is not None and anchor is not None:
        where.append("id <= %s")
        params.append(anchor)
    clause = " WHERE " + " AND ".join(where) if where else ""
    sql = ("SELECT id, username, reply, authdate, " + ("nasipaddress" if has_ip else "''") + ", "
           + ("nasidentifier" if has_id else "''") + ", "
           + ("calledstationid" if has_st else "''") + ", "
           + ("callingstationid" if has_from else "''") + " FROM radpostauth")
    size = max(1, min(int(limit), 20000))
    with connections[DB].cursor() as cur:
        if page is not None:
            cur.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM radpostauth" + clause, params)
            total, latest = cur.fetchone()
            if anchor is None:
                anchor = latest
                clause += (" AND " if clause else " WHERE ") + "id <= %s"
                params.append(anchor)
            pages = max(1, (total + size - 1) // size)
            page = min(max(1, page), pages)
            cur.execute(sql + clause + " ORDER BY id DESC LIMIT %s OFFSET %s",
                        [*params, size, (page - 1) * size])
        else:
            cur.execute(sql + clause + " ORDER BY id DESC LIMIT %s", [*params, size])
        rows = cur.fetchall()
    from datetime import timedelta, timezone as dt_tz
    shift = timedelta(seconds=_LOGIN_COLS.get("offset", 0))
    as_utc = lambda t: (t - shift).replace(tzinfo=dt_tz.utc) if t is not None and t.tzinfo is None else t
    # name: NAS Clients / Device Inventory first, then the name the device itself sent (NAS-Identifier)
    out = [{"username": u, "reply": r or "", "authdate": as_utc(t), "nas_ip": ip or "", "nas_id": nid or "",
            "station": rules.readable_station(st), "from_ip": rules.readable_station(fr), "device": name_of(ip) or (nid or "")}
           for _, u, r, t, ip, nid, st, fr in rows]
    if page is not None:
        for row, raw in zip(out, rows):
            row["id"] = str(raw[0])
        return out, has_ip, {"total": total, "page": page, "pages": pages, "size": size, "anchor": str(anchor)}
    return out, has_ip


def paged_logins(q="", since=None, until=None, result="", page=1, size=10, anchor=None):
    return recent_logins(q=q, limit=size, since=since, until=until, result=result, page=page, anchor=anchor)


def _session_filter(username, limit):
    """Report jobs query one bounded set of identities. Other callers retain their row limit."""
    if isinstance(username, tuple):
        return " AND LOWER(username) = ANY(%s)", [list(username)]
    if username or limit is None:
        return " AND LOWER(username) = LOWER(%s)", [username]
    return "", []


def accepted_logins(since, nas_ips, username="", limit=20000, until=None):
    """Successful logins (Access-Accept) since `since` (an aware datetime) on the given device addresses,
    oldest first: [(username, nas_ip, time in UTC, Calling-Station-Id or "")]. Used by the Session Log to know
    when a session began and where the user came from.
    [] when radpostauth does not record the device (enable_login_log.sh not run) or no address is given."""
    from datetime import timedelta, timezone as dt_tz
    from django.db import connections
    ips = sorted({ip for ip in nas_ips if ip})
    cols = _login_columns()
    if not ips or "nasipaddress" not in cols:
        return []
    shift = timedelta(seconds=_LOGIN_COLS.get("offset", 0))
    cutoff = since.astimezone(dt_tz.utc).replace(tzinfo=None) + shift
    user_sql, user_params = _session_filter(username, limit)
    calling = "callingstationid" if "callingstationid" in cols else "''"
    sql = ("SELECT username, nasipaddress, authdate, " + calling + " FROM radpostauth "
           "WHERE authdate >= %s AND reply = 'Access-Accept' "
           + ("AND authdate < %s " if until is not None else "")
           + "AND nasipaddress = ANY(%s)" + user_sql
           + " ORDER BY authdate DESC" + (" LIMIT %s" if limit is not None else ""))
    params = ([cutoff] + ([_db_clock(until)] if until is not None else []) + [ips]
              + user_params + ([max(1, int(limit))] if limit is not None else []))
    with connections[DB].cursor() as cur:
        cur.execute(sql, params)
        rows = cur.fetchall()
    out = []
    for u, ip, t, fr in reversed(rows):
        t = _from_db_clock(t, shift)
        if t is not None:
            out.append((u, ip, t, fr or ""))
    return out



def session_report_usernames(since, until, nas_ips, *, open_since=None):
    """Discover successful-login and eligible-stop identities independently, with coverage."""
    from django.db import DatabaseError, connections
    ips = sorted({ip for ip in nas_ips if ip and is_single_ip(ip)})
    if not ips:
        return {}, []
    users, unavailable = {}, []
    try:
        columns = _login_columns()
        if "nasipaddress" not in columns:
            unavailable.append("RADIUS login device history")
        else:
            with connections[DB].cursor() as cur:
                cur.execute("SELECT LOWER(username), COUNT(*) FROM radpostauth WHERE authdate >= %s "
                            "AND authdate < %s AND reply = 'Access-Accept' AND nasipaddress = ANY(%s) GROUP BY 1",
                            [_db_clock(since), _db_clock(until), ips])
                for name, count in cur:
                    users[name or ""] = users.get(name or "", 0) + count
    except DatabaseError:
        unavailable.append("RADIUS login identity discovery")
    try:
        with connections[DB].cursor() as cur:
            cur.execute("SELECT LOWER(username), COUNT(*) FROM radacct WHERE acctstoptime >= %s "
                        "AND acctstoptime < %s AND (acctsessiontime > 0 OR acctstoptime > acctstarttime) "
                        "AND nasipaddress = ANY(%s::inet[]) GROUP BY 1", [_db_clock(since), _db_clock(until), ips])
            for name, count in cur:
                users[name or ""] = users.get(name or "", 0) + count
    except DatabaseError:
        unavailable.append("RADIUS stop identity discovery")
    if open_since is not None:
        # Ongoing sessions can have no recorded login or stop in the look-back,
        # including new accounting-only connections.
        try:
            with connections[DB].cursor() as cur:
                cur.execute("SELECT LOWER(username), COUNT(*) FROM radacct WHERE acctstoptime IS NULL "
                            "AND acctstarttime < %s AND COALESCE(acctupdatetime, acctstarttime) >= %s "
                            "AND nasipaddress = ANY(%s::inet[]) GROUP BY 1",
                            [_db_clock(until), _db_clock(open_since), ips])
                for name, count in cur:
                    users[name or ""] = users.get(name or "", 0) + count
        except DatabaseError:
            unavailable.append("RADIUS open identity discovery")
    return users, unavailable


_RADIUS_DEVICES = {"at": None, "ips": []}
RADIUS_DEVICES_KEEP = timedelta(minutes=10)


def radius_devices(since):
    """Device addresses with at least one Access-Accept since `since`: the devices that log in through RADIUS
    (break-glass logins are looked for on these only). [] when radpostauth does not record the device address.
    The break-glass check asks every minute for the last 30 days; that list changes slowly, so the answer is kept
    for 10 minutes instead of reading 30 days of radpostauth each time (index dbms_authdate, manage.py radius_init)."""
    import time
    from datetime import timezone as dt_tz
    from django.db import connections
    cached = _RADIUS_DEVICES
    if cached["at"] is not None and time.monotonic() - cached["at"] < RADIUS_DEVICES_KEEP.total_seconds():
        return list(cached["ips"])
    cols = _login_columns()
    if "nasipaddress" not in cols:
        return []
    cutoff = since.astimezone(dt_tz.utc).replace(tzinfo=None) + timedelta(seconds=_LOGIN_COLS.get("offset", 0))
    with connections[DB].cursor() as cur:
        cur.execute("SELECT DISTINCT nasipaddress FROM radpostauth WHERE authdate >= %s AND reply = 'Access-Accept'",
                    [cutoff])
        ips = [ip for (ip,) in cur.fetchall() if ip]
    cached.update(at=time.monotonic(), ips=ips)
    return list(ips)


def _from_db_clock(t, shift):
    """A time read from radpostauth / radacct -> aware UTC (None when it cannot be read)."""
    from datetime import datetime, timezone as dt_tz
    if isinstance(t, str):                          # SQLite gives text
        try:
            t = datetime.fromisoformat(t)
        except ValueError:
            return None
    if t is not None and t.tzinfo is None:
        t = (t - shift).replace(tzinfo=dt_tz.utc)
    return t


def accounting_stops(since, nas_ips, username="", limit=20000, until=None, usernames=()):
    """Logouts reported by RADIUS accounting (Accounting-Stop: radacct.acctstoptime) since `since`, oldest first:
    [(username, nas_ip, session start in UTC or None, stop time in UTC, Calling-Station-Id or "")].
    Rows of the given device addresses, plus - for a device behind NAT, whose NAS-IP-Address is its private
    address and not the one on NAS Clients - the rows of `usernames` on any address (the caller matches those
    to their login). Session Log uses them to close a session when the device does not send a logout message by
    syslog. [] when no address is given; raises DatabaseError when the radacct table is missing (the caller
    ignores it)."""
    from datetime import timedelta
    from django.db import connections
    ips = sorted({ip for ip in nas_ips if ip and is_single_ip(ip)})     # radacct.nasipaddress is inet
    if not ips:
        return []
    user_sql, user_params = _session_filter(username, limit)
    names = sorted({u.casefold() for u in usernames if u and (isinstance(username, tuple) or not username or u.casefold() == username.casefold())})
    _login_columns()                                # finds the database clock offset (_LOGIN_COLS["offset"])
    shift = timedelta(seconds=_LOGIN_COLS.get("offset", 0))
    where = "nasipaddress = ANY(%s::inet[])"
    where_params = [ips]
    if names:
        where = "(" + where + " OR LOWER(username) = ANY(%s))"
        where_params.append(names)
    # a session that lasted some time: per-command accounting (Juniper interactive-commands, Cisco
    # "aaa accounting commands") writes Stop records of length 0, which are not logouts
    sql = ("SELECT username, host(nasipaddress), acctstarttime, acctstoptime, callingstationid FROM radacct "
           "WHERE acctstoptime >= %s AND (acctsessiontime > 0 OR acctstoptime > acctstarttime) "
           + ("AND acctstoptime < %s " if until is not None else "")
           + "AND " + where + user_sql
           + " ORDER BY acctstoptime DESC" + (" LIMIT %s" if limit is not None else ""))
    params = ([_db_clock(since)] + ([_db_clock(until)] if until is not None else []) + where_params
              + user_params + ([max(1, int(limit))] if limit is not None else []))
    with connections[DB].cursor() as cur:
        cur.execute(sql, params)
        rows = cur.fetchall()
    out = []
    for u, ip, start, stop, fr in reversed(rows):
        stop = _from_db_clock(stop, shift)
        if stop is not None:
            out.append((u, ip, _from_db_clock(start, shift), stop, fr or ""))
    return out



def accounting_stop_devices(since, until, nas_ips):
    """Known NAS addresses which have sent real session Stops in the read window.

    This fleet-wide evidence is independent of the account batch. A stop-only
    accounting session must not be marked inactive just because another user's
    Stop appears in a different report batch.
    """
    from django.db import connections
    ips = sorted({ip for ip in nas_ips if ip and is_single_ip(ip)})
    if not ips:
        return []
    _login_columns()
    with connections[DB].cursor() as cur:
        cur.execute("SELECT DISTINCT host(nasipaddress) FROM radacct "
                    "WHERE acctstoptime >= %s AND acctstoptime < %s "
                    "AND (acctsessiontime > 0 OR acctstoptime > acctstarttime) "
                    "AND nasipaddress = ANY(%s::inet[])",
                    [_db_clock(since), _db_clock(until), ips])
        return [ip for (ip,) in cur.fetchall()]


def accounting_open(since, nas_ips, username="", limit=5000, usernames=()):
    """Sessions RADIUS accounting still holds open (a Start, no Stop yet), heard from since `since`:
    [(username, nas_ip, session start in UTC or None, last word in UTC (Interim-Update, else the Start),
    Calling-Station-Id or "", Acct-Interim-Interval in seconds or None)]. Rows of the given device addresses, plus the rows of `usernames` on any address
    (a device behind NAT, see accounting_stops). Session Log keeps such a session Active while the user is idle.
    Per-command accounting (a Start / Stop of length 0) never stays open, so it is not here."""
    from datetime import timedelta
    from django.db import connections
    ips = sorted({ip for ip in nas_ips if ip and is_single_ip(ip)})
    if not ips:
        return []
    user_sql, user_params = _session_filter(username, limit)
    names = sorted({u.casefold() for u in usernames if u and (isinstance(username, tuple) or not username or u.casefold() == username.casefold())})
    _login_columns()
    shift = timedelta(seconds=_LOGIN_COLS.get("offset", 0))
    where = "nasipaddress = ANY(%s::inet[])"
    where_params = [ips]
    if names:
        where = "(" + where + " OR LOWER(username) = ANY(%s))"
        where_params.append(names)
    sql = ("SELECT username, host(nasipaddress), acctstarttime, COALESCE(acctupdatetime, acctstarttime), "
           "callingstationid, " + ("acctinterval" if "acctinterval" in _LOGIN_COLS.get("acct", ()) else "NULL")
           + " FROM radacct WHERE acctstoptime IS NULL "
           "AND COALESCE(acctupdatetime, acctstarttime) >= %s AND " + where
           + user_sql + " ORDER BY acctstarttime DESC" + (" LIMIT %s" if limit is not None else ""))
    params = [_db_clock(since), *where_params] + user_params + ([max(1, int(limit))] if limit is not None else [])
    with connections[DB].cursor() as cur:
        cur.execute(sql, params)
        rows = cur.fetchall()
    out = []
    for u, ip, start, seen, fr, interval in reversed(rows):
        seen = _from_db_clock(seen, shift)
        if seen is not None:
            out.append((u, ip, _from_db_clock(start, shift), seen, fr or "", interval))
    return out

SUMMARY_WINDOWS = (24, 24 * 7, 24 * 30, 24 * 90, 24 * 365)   # = core.period.PRESETS


def login_summary(hours=24, since=None, until=None):
    """What happened in the last `hours` (or from `since` to `until`, aware datetimes): attempts, accepted /
    rejected, how many different users and devices.

    radpostauth.authdate is written in the database server's own clock, so the cutoff is computed in that
    clock (the offset found by _login_columns()). Uses the dbms_authdate index created by radius_init."""
    from datetime import datetime, timedelta, timezone as dt_tz
    from django.db import connections
    hours = hours if hours in SUMMARY_WINDOWS else 24
    cols = _login_columns()
    has_ip = "nasipaddress" in cols
    if since is None:
        since = datetime.now(dt_tz.utc) - timedelta(hours=hours)
    where, params = "authdate >= %s", [_db_clock(since)]
    if until is not None:
        where, params = where + " AND authdate < %s", params + [_db_clock(until)]
    where += " AND (reply = 'Access-Accept' OR authdate >= %s)"      # failed logins exist for 24 hours only
    params.append(_db_clock(datetime.now(dt_tz.utc) - REJECTED_KEEP))
    device_count = ("COUNT(DISTINCT CASE WHEN nasipaddress <> '' THEN nasipaddress END)" if has_ip else "0")
    with connections[DB].cursor() as cur:
        cur.execute("SELECT COUNT(*), SUM(CASE WHEN reply = 'Access-Accept' THEN 1 ELSE 0 END), "
                    "COUNT(DISTINCT username), "
                    "COUNT(DISTINCT CASE WHEN reply = 'Access-Accept' THEN username END), "
                    + device_count + " FROM radpostauth WHERE " + where, params)
        total, accepted, users, accepted_users, devices_n = cur.fetchone()
    total, accepted = int(total or 0), int(accepted or 0)
    return {"hours": hours, "total": total, "accepted": accepted, "rejected": total - accepted,
            "users": int(users or 0), "accepted_users": int(accepted_users or 0),
            "devices": int(devices_n or 0), "device_logging": has_ip}


def limit_violations(hours=24):
    """Keep the list-only contract for notification consumers."""
    return limit_diagnostic(hours)[1]


def limit_diagnostic(hours=24):
    try:
        return _limit_diagnostic(hours)
    except Exception:
        logger.warning("Could not check per-device login limits", exc_info=True)
        return "unavailable", []


def _limit_diagnostic(hours=24):
    """Logins FreeRADIUS ACCEPTED on a device outside the user's allowed list, in the last `hours`.
    Any row means the per-device limit is not enforced (dbms_device_limit policy missing from
    authorize { }) or a switch sends its requests from an address that is not the one in NAS Clients.
    Needs the device columns of radpostauth (deploy/radius/enable_login_log.sh); unsupported without them."""
    from datetime import datetime, timedelta, timezone as dt_tz
    from django.db import connections
    if "nasipaddress" not in _login_columns():
        return "unsupported", []
    cutoff = _db_clock(datetime.now(dt_tz.utc) - timedelta(hours=int(hours)))
    with connections[DB].cursor() as cur:
        cur.execute("SELECT to_regclass('radcheck') IS NOT NULL")
        has_radcheck = bool(cur.fetchone()[0])
    known_user_sql = (
        "SELECT 1 FROM radcheck rc WHERE LOWER(BTRIM(rc.username)) = LOWER(BTRIM(p.username))"
        if has_radcheck
        else "SELECT 1 FROM dbms_user_nas a WHERE LOWER(a.username) = LOWER(BTRIM(p.username))"
    )
    # A later policy edit invalidates earlier samples. Apply it before both COUNT and LIMIT
    # so stale groups cannot displace a current warning. Both tables use the RADIUS connection.
    sql = f"""
        WITH user_changes AS (
            SELECT LOWER(target) AS username, MAX(created_at) AS changed
            FROM radius_auditlog
            WHERE action IN ('user.create', 'user.update') AND created_at >= %s
            GROUP BY LOWER(target)
        ), nas_changes AS (
            SELECT target AS nasname, MAX(created_at) AS changed
            FROM radius_auditlog
            WHERE action = 'nas.update' AND created_at >= %s
            GROUP BY target
        )
        SELECT p.username, p.nasipaddress, MAX(p.authdate), COUNT(*)
        FROM radpostauth p
        LEFT JOIN user_changes u ON u.username = LOWER(BTRIM(p.username))
        LEFT JOIN nas_changes n ON n.nasname = p.nasipaddress
        WHERE p.reply = 'Access-Accept' AND p.nasipaddress <> '' AND p.authdate >= %s
          AND (u.changed IS NULL OR p.authdate >= u.changed)
          AND (n.changed IS NULL OR p.authdate >= n.changed)
          AND EXISTS ({known_user_sql})
          AND NOT EXISTS (SELECT 1 FROM dbms_user_nas d WHERE LOWER(d.username) = LOWER(BTRIM(p.username))
                          AND d.nasname IN (%s, p.nasipaddress))
        GROUP BY p.username, p.nasipaddress
        HAVING MAX(p.id) > COALESCE((SELECT MAX(r.id) FROM radpostauth r
            WHERE LOWER(BTRIM(r.username)) = LOWER(BTRIM(p.username))
              AND r.nasipaddress = p.nasipaddress AND r.reply = 'Access-Reject'), 0)
        ORDER BY MAX(p.authdate) DESC, p.username, p.nasipaddress LIMIT 20
    """
    with connections[DB].cursor() as cur:
        cur.execute(sql, [cutoff, cutoff, cutoff, ALL_DEVICES])
        rows = cur.fetchall()
    from django.utils import timezone as dj_tz
    name_of = device_namer()
    local = lambda t: dj_tz.localtime(t) if getattr(t, "tzinfo", None) is not None else t   # timestamptz is UTC
    return "checked", [
        {"username": u, "ip": ip, "device": name_of(ip), "count": n,
         "last": local(t).strftime("%d %b %Y, %I:%M %p") if hasattr(t, "strftime") else str(t or "")}
        for u, ip, t, n in rows
    ]


def paged_nas(query, paging):
    from django.db.models import Case, CharField, F, OuterRef, Q, Subquery, Value, When
    from django.db.models.functions import Coalesce, Concat

    roles = NasRole.objects.filter(nasname=OuterRef("nasname")).values("role")[:1]
    rows = Nas.objects.defer("secret").annotate(network_role=Coalesce(Subquery(roles), Value("Other")))
    unfiltered = rows.count()
    if query:
        vendor = Case(*(When(type=key, then=Value(label)) for key, label in rules.VENDORS),
                      default=F("type"), output_field=CharField())
        display = Concat("shortname", Value(" "), "nasname", Value(" "), vendor, Value(" "), "network_role")
        rows = rows.alias(display=display).filter(Q(display__icontains=query) | Q(type__icontains=query))
    window, meta = paging.window(rows.count() if query else unfiltered)
    meta["unfiltered"] = unfiltered
    return [{"id": d.pk, "name": d.shortname, "nasname": d.nasname, "vendor": d.type,
             "role": d.network_role, "description": d.description or ""}
            for d in rows.order_by("shortname", "pk")[window]], meta


def nas_rows():
    """NAS Clients list. Shared secrets are NOT included: one is sent only when asked for (get_nas)."""
    roles = roles_by_nasname()
    return [{"id": d.pk, "name": d.shortname, "nasname": d.nasname, "vendor": d.type,
             "role": roles.get(d.nasname, "Other"), "description": d.description or ""}
            for d in Nas.objects.order_by("shortname")]


def nas_addresses():
    """[(address or network, vendor type)] of every NAS Clients entry, for the syslog receiver's allow-list."""
    return [((n or "").strip(), t or "") for n, t in Nas.objects.values_list("nasname", "type")]


def get_nas(pk):
    """One NAS client as a NasClient (secret included: the caller decides whether to show it); 404 when missing."""
    device = Nas.objects.filter(pk=pk).first()
    if device is None:
        raise NotFound("NAS device not found")
    return NasClient(id=device.pk, nasname=device.nasname, shortname=device.shortname, type=device.type,
                     secret=device.secret, description=device.description or "")


def nas_exists(nasname):
    return Nas.objects.filter(nasname=nasname).exists()


def admin_events(limit=500):
    """Changes made on the RADIUS pages, newest first, as AuditEntry values (Activity Logs > Administrative audit
    trail shows them beside the panel's own). The action keeps a "radius." prefix to tell the two apart."""
    from django.db import DatabaseError
    try:
        rows = list(AuditLog.objects.all()[:limit])
    except DatabaseError as exc:
        # A missing table or denied read also makes this source unavailable.
        logger.warning("Could not read RADIUS audit history (%s)", type(exc).__name__)
        raise Unavailable("RADIUS history is unavailable.") from exc
    return _audit_entries(rows)


def admin_event_window(window):
    from django.db import DatabaseError
    try:
        rows = AuditLog.objects.order_by("-created_at", "-pk")
        return rows.count() if window is None else _audit_entries(rows[window])
    except DatabaseError as exc:
        raise Unavailable("RADIUS history is unavailable.") from exc


def _audit_entries(rows):
    return [AuditEntry(id=r.id, ts=r.created_at, username=r.actor, action="radius." + r.action, target=r.target,
                       detail=r.detail, remote_addr=r.ip) for r in rows]
