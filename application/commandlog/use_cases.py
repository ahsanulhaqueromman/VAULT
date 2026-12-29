"""Session Log - use cases: Command History, the sessions (who was on which device, from where, from when to when,
and what they did), the syslog receiver's state, the syslog senders, and the From column of Authentication Audit.

The syslog events come through the SessionLogStore port, the FreeRADIUS logins and logouts through RadiusLogins.
The rules are domain/commandlog (sessions.py builds the sessions, radius_events.py reads RADIUS, rules.py the
rest). A RADIUS database that cannot be read only makes the sessions less complete: they then start at the
first command and have no RADIUS logout. Presentation gets an instance from config/container.py.
"""
import logging
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import timedelta

from domain.commandlog import break_glass, hardware_alarms, radius_events, rules
from domain.commandlog import sessions as sessions_rules
from domain.commandlog.syslog_parsers import KINDS
from domain.shared.errors import Unavailable

logger = logging.getLogger("dbms")
SAVE_REPORT_WINDOW = timedelta(days=30)   # a device that reported a save this recently reports its saves


def _identity_batches(counts):
    batch, size = [], 0
    for name, count in sorted(counts.items()):
        if batch and (len(batch) >= 50 or size + count > 10000):
            yield tuple(batch)
            batch, size = [], 0
        batch.append(name)
        size += count
    if batch:
        yield tuple(batch)


def _accounting_start_events(events):
    """Return an indexed helper to restore missing login context for known NAS accounting.

    A real login within the correlation window is preferred. Accounting starts outside
    the read window (or without any matching login) are independent evidence, not a
    guessed login. Never manufacture a login for an unrecognised NAT address.
    """
    by_source = defaultdict(list)
    for e in events:
        if e["kind"] == "login":
            key = (e["username"].casefold(), e["device_ip"])
            by_source[key + (None,)].append(e["ts"])
            by_source[key + (e["source_ip"],)].append(e["ts"])
    for times in by_source.values():
        times.sort()
    added = set()

    def add(username, ip, started, source):
        if started is None:
            return
        key = (username.casefold(), ip)
        # an address-less login is eligible; a different known address is not.
        candidates = (by_source[key + (source,)], by_source[key + ("",)]) if source else (by_source[key + (None,)],)
        for times in candidates:
            i = bisect_left(times, started)
            if any(abs(t - started) <= radius_events.SAME_LOGIN for t in times[max(0, i - 1):i + 1]):
                return
        ident = key + (started, source)
        if ident not in added:
            events.append({"id": 0, "ts": started, "username": username, "device_ip": ip,
                           "kind": "login", "command": "", "source_ip": source, "result": "",
                           "radius": True, "accounting_start": True})
            added.add(ident)
    return add


class SessionLogUseCases:
    def __init__(self, store, radius, clock):
        """clock() -> aware datetime now."""
        self.store, self.radius, self.clock = store, radius, clock

    def namer(self):
        """ip -> device name: NAS Clients / Device Inventory first, else the host name the device sends in syslog."""
        return self.radius.namer(self.store.hostnames())

    # ---------- Command History ----------
    def history(self, hours=24, q="", kind="", limit=500, since=None, until=None):
        """Events of the last `hours` - or from `since` to `until` (aware datetimes) - newest first, at most `limit`,
        matching the search, plus the period's totals. q matches a user, a device address or name, the user's
        address or the command text."""
        hours = rules.window(hours)
        since = since or self.clock() - timedelta(hours=hours)
        data = self.store.history(since, until, (q or "").strip()[:100], kind if kind in KINDS else "", limit,
                                  self.namer())
        return {"hours": hours, **data, "limit": limit}

    # ---------- sessions: one user's stay on one device, from login to logout ----------
    def sessions(self, hours=24, q="", user="", device="", with_events=False, limit=500, since=None, until=None,
                 *, complete=False, as_of=None, include_open=False, report_context=None):
        """Sessions of the last `hours`, newest activity first. Built from the syslog events plus the RADIUS logins
        (Access-Accept) and logouts (accounting Stop) of every NAS Clients device, so a session has its start
        time even when the device does not log logins, and a device whose syslog does not arrive still shows
        who logged in. user = exactly one user, device = exactly one device address."""
        hours = rules.window(hours)
        now = as_of or self.clock()
        since = since or now - timedelta(hours=hours)
        read_from = since - rules.LOOK_BACK
        if complete and not (isinstance(user, tuple) and user):
            raise ValueError("Complete reconstruction requires a batch of users")
        events, truncated = self.store.session_events(read_from, until, user, device, None if complete else rules.MAX_EVENTS)
        read_options = {"limit": None} if complete else {}
        unavailable = []
        if report_context is not None:
            devices = set(report_context["devices"])
        else:
            devices = set(self.store.syslog_devices())
            try:
                devices |= {a for a, _ in self.radius.nas_addresses() if rules.is_single_ip(a)}
            except Unavailable:
                logger.warning("Session Log: NAS Clients could not be read; only devices that sent syslog are shown")
                unavailable.append("NAS clients")
        if device:
            devices &= {device}
        logins = []
        try:   # Calling-Station-Id, when it is an address, is where the user came from
            logins = [(u, ip, t, radius_events.user_address(calling))
                      for u, ip, t, calling in self.radius.accepted_logins(read_from, devices, user, until, **read_options)]
        except Unavailable:
            logger.warning("Session Log: RADIUS logins could not be read; sessions start at the first command")
            unavailable.append("RADIUS logins")
        for username, ip, t, source in logins:
            events.append({"id": 0, "ts": t, "username": username, "device_ip": ip, "kind": "login",
                           "command": "", "source_ip": source, "result": "", "radius": True})
        restore_start = _accounting_start_events(events)
        stopping, online = set(report_context.get("stopping", ())) if report_context else set(), []
        try:   # logouts from RADIUS accounting (Stop), for devices whose syslog logout message does not arrive
            stops = self.radius.accounting_stops(read_from, devices, user, until, {u for u, *_ in logins}, **read_options)
            direct_stops = {(u.casefold(), ip, started, stop) for u, ip, started, stop, _ in stops if ip in devices}
            for username, ip, t, started, source in radius_events.place_stops(stops, logins, devices, with_source=True):
                stopping.add(ip)
                # The known NAS accounting row supplies the original start, even if it predates look-back.
                if started is not None and started <= t and (username.casefold(), ip, started, t) in direct_stops:
                    restore_start(username, ip, started, source)
                events.append({"id": 0, "ts": t, "username": username, "device_ip": ip, "kind": "logout",
                               "command": "", "source_ip": source, "result": "", "radius": True, "started": started})
        except Unavailable:
            logger.debug("Session Log: no RADIUS accounting (radacct) to read logouts from")
            unavailable.append("RADIUS accounting stops")
        if until is None or include_open:
            def _has_interim(row):
                if len(row) <= 5 or row[5] is None:
                    return False
                try:
                    return int(row[5]) > 0
                except (TypeError, ValueError):
                    return False

            try:   # sessions accounting still holds open: Active while the user is idle (devices that send Stops or Interim-Updates)
                rows = self.radius.accounting_open(now - radius_events.OPEN_FRESH, devices, user,
                                                   {u for u, *_ in logins}, **read_options)
                # a device that sends Interim-Updates and went quiet lost its Stop: not Active for 12 hours;
                # a device that never sent a Stop and has no Interim-Update interval is not trusted.
                open_rows = [r for r in rows if radius_events.still_open(r[3], r[5] if len(r) > 5 else None, now)]
                interim_rows = [r[:5] for r in open_rows if _has_interim(r)]
                stop_only_rows = [r[:5] for r in open_rows if not _has_interim(r)]
                # Fresh interim accounting is positive evidence of an open session, including
                # those without a recorded Access-Accept; older stop-only accounting is trusted
                # only for devices known to send Stops.
                trusted_rows = interim_rows + [r for r in stop_only_rows if r[1] in stopping]
                for username, ip, started, seen, calling in trusted_rows:
                    if ip in devices and started is not None and started <= now:
                        restore_start(username, ip, started, radius_events.user_address(calling))
                online = [
                    (u, ip, started, source)
                    for u, ip, _seen, started, source in radius_events.place_stops(interim_rows, logins, devices, with_source=True)
                    if started is not None and started <= now
                ]
                if stopping and stop_only_rows:
                    online.extend(
                        (u, ip, started, source)
                        for u, ip, _seen, started, source in radius_events.place_stops(stop_only_rows, logins, devices, with_source=True)
                        if ip in stopping and started is not None and started <= now
                    )
            except Unavailable:
                logger.debug("Session Log: open RADIUS accounting sessions could not be read")
                unavailable.append("RADIUS open accounting")
        events.sort(key=lambda e: (e["ts"], e["id"]))
        save_known = None
        if report_context is not None:
            save_known = report_context["save_known"]
            namer = report_context["namer"]
        else:
            try:   # Only for devices that report their saves
                save_known = self.store.save_reporters(now - SAVE_REPORT_WINDOW)
            except Unavailable:
                logger.debug("Session Log: the devices that report their saves could not be read")
            namer = self.namer()
        out, totals = sessions_rules.assemble(events, since, now, q=q, name_of=namer, limit=limit,
                                              with_events=with_events, online=online, save_known=save_known)
        return {"hours": hours, "sessions": out, "totals": totals, "truncated": truncated,
                "unavailable": unavailable}

    def report_batches(self, *, since, until, now, q="", device="", include_open=False, active_only=False):
        """Yield complete reconstructed rows per identity rather than cutting a raw-event page.

        Each batch also carries any unavailable source diagnostics. The report index must not publish
        an authoritative complete result if identity discovery or one of these sources fails.
        """
        read_from = since - rules.LOOK_BACK
        identity_since = now - sessions_rules.OPEN_FOR if active_only else read_from
        users = Counter(self.store.session_usernames(identity_since, until, device))
        unavailable = []
        devices = set(self.store.syslog_devices())
        try:
            devices |= {a for a, _ in self.radius.nas_addresses() if rules.is_single_ip(a)}
        except Unavailable:
            unavailable.append("NAS clients")
        if device:
            devices &= {device}
        try:
            open_since = now - radius_events.OPEN_FRESH if include_open else None
            radius_users, source_unavailable = self.radius.report_usernames(identity_since, until, devices,
                                                                           open_since=open_since)
            users.update(radius_users)
            unavailable.extend(source_unavailable)
        except Unavailable:
            unavailable.append("RADIUS report identity discovery")
        save_known = None
        try:
            save_known = self.store.save_reporters(now - SAVE_REPORT_WINDOW)
        except Unavailable:
            unavailable.append("Configuration save history")
        stopping = ()
        if include_open:
            try:
                stopping = self.radius.accounting_stop_devices(read_from, until, devices)
            except Unavailable:
                unavailable.append("RADIUS stop device coverage")
        context = {"devices": devices, "save_known": save_known, "namer": self.namer(), "stopping": stopping}
        yield {"sessions": [], "unavailable": unavailable, "truncated": False}
        # Avoid a separate round-trip to both databases per account. Keep busy identities
        # whole, even if they alone exceed the target, so a page never cuts a session in two.
        for batch in _identity_batches(users):
            yield self.sessions(q=q, user=batch, device=device, with_events=not active_only, limit=None,
                                since=since, until=until, complete=True, as_of=now,
                                include_open=include_open, report_context=context)

    def active_sessions(self):
        """Sessions with no logout and recent activity (the Dashboard's Active Sessions card)."""
        now = self.clock()
        since = now - radius_events.OPEN_FRESH
        # Candidate identities come only from recent activity or fresh accounting.
        # Reconstruct each candidate completely, with no arbitrary event or row cap.
        rows, missing = [], set()
        for batch in self.report_batches(since=since, until=now, now=now, include_open=True, active_only=True):
            rows.extend(s for s in batch["sessions"] if s["status"] == "active")
            missing.update(batch["unavailable"])
        if missing:
            logger.warning("Active Sessions coverage incomplete: %s", ", ".join(sorted(missing)))
        return sorted(rows, key=lambda s: s["start"] or s["last"], reverse=True)

    def last_changes(self, hours=24 * 7):
        """{device ip: (time, username)} of each device's newest configuration change in the last `hours`."""
        return self.store.last_changes(self.clock() - timedelta(hours=hours))

    def change_state(self, since, ips=None):
        """(real {ip: [change times]}, saved {ip: time a save covers}, autosave {ip}) of the changes from `since`
        (an aware datetime), of the devices `ips` (None = every device): what backup-on-change reads to know when
        it backs up a device."""
        return self.store.change_state(since, ips)

    def real_change_users(self, since, ips=None):
        """{device ip: username} of each device's newest real configuration change (ignoring saves/echoes/replies)."""
        return self.store.real_change_users(since, ips)

    # ---------- the receiver and the senders ----------
    def _allowed(self):
        """(exact, networks) of NAS Clients, or None when it cannot be read."""
        try:
            return rules.parse_allowed(self.radius.nas_addresses())
        except Unavailable:
            return None

    def receiver_status(self):
        """{"running", "seen", "port", "heartbeat", "rejected", "rejected_last_ip", "rejected_at", "dropped"}."""
        def allowed(ip):
            lists = self._allowed()
            return bool(lists) and rules.is_allowed(ip, *lists)
        return rules.receiver_view(self.store.receiver_state(), self.clock(), allowed)

    def sources(self):
        """Devices that send syslog, newest first, with how many of their messages were user actions. Only devices
        still on NAS Clients (a deleted one is no longer accepted by the receiver); every sender when NAS Clients
        cannot be read."""
        name_of, lists = self.namer(), self._allowed()
        return [{**s, "device": name_of(s["ip"])} for s in self.store.syslog_sources(500)
                if lists is None or rules.is_allowed(s["ip"], *lists)]

    def source_page(self, number, size):
        """Apply NAS visibility before the database counts and slices sender rows."""
        lists = self._allowed()
        allowed = None
        if lists is not None:
            allowed = set(lists[0])
            if lists[1]:
                allowed.update(ip for ip in self.store.syslog_devices() if rules.is_allowed(ip, *lists))
        rows, pagination = self.store.source_page(allowed, number, size)
        name_of = self.namer() if rows else None
        return [{**s, "device": name_of(s["ip"])} for s in rows], pagination

    def dismiss_note(self, note):
        """Clear one Session Log note ("rejected" or "dropped"). False for an unknown note."""
        return self.store.dismiss_note(note)

    # ---------- hardware alarms (power supply, fan, temperature, CPU) read from the devices' syslog ----------
    def hardware_alarms(self, limit=50, *, with_names=True):
        """Open alarms, newest first, each with its device's name and what it is about:
        {"count": all open, "rows": [{id, device_ip, name, kind, part, label, text, first_at, last_at, count}]}."""
        rows, total = self.store.open_alarms(limit)
        # Inventory already has the names. Avoid an extra fleet lookup and a RADIUS dependency.
        name_of = self.namer() if rows and with_names else lambda ip: ""
        return {"count": total,
                "rows": [{**r, "name": name_of(r["device_ip"]), "label": hardware_alarms.label(r["kind"], r["part"]),
                          "severity": hardware_alarms.SEVERITY.get(r["kind"], "warning")} for r in rows]}

    def alarm_notices(self):
        """The top-bar notification cards for the open alarms, one per kind."""
        return hardware_alarms.notices(self.hardware_alarms(500)["rows"])

    def dismiss_alarm(self, alarm_id, username):
        """Close an open alarm by hand -> {device_ip, kind, part}, or None when there is no such open alarm."""
        return self.store.dismiss_alarm(alarm_id, username)

    def ringing(self):
        """The alarms that ring in the browser (popup and sound on every open screen) until someone silences them:
        open power supply, fan and temperature alarms not silenced yet. {"sound": the Ring switch, "rows": [{id,
        device_ip, name, kind, part, label, text, first_at}]}; no rows while the Ring switch is off."""
        if not self.store.alarm_sound_on():
            return {"sound": False, "rows": []}
        rows = hardware_alarms.ringing(self.hardware_alarms(500)["rows"])
        return {"sound": True, "rows": [{k: r[k] for k in ("id", "device_ip", "name", "kind", "part", "label", "text",
                                                            "first_at")} for r in rows]}

    def silence_alarm(self, alarm_id, username):
        """Stop one alarm ringing for everyone (it stays open until it clears) -> {device_ip, kind, part}, or None
        when there is no such alarm still ringing."""
        return self.store.silence_alarm(alarm_id, username)

    def silence_all_alarms(self, username):
        """Stop every ringing alarm -> how many."""
        return self.store.silence_all_alarms(username, hardware_alarms.RINGS)

    # ---------- break-glass: device logins that did not go through RADIUS ----------
    def check_break_glass(self):
        """Look for syslog logins (settled, of the last break_glass.LOOK_BACK) with no RADIUS Access-Accept for the
        same user on the same device, on devices that log in through RADIUS, and record them. Runs every minute
        from the background threads. Returns how many new ones were found (0 while the switch is off or RADIUS
        cannot be read: a RADIUS outage must not look like a flood of local logins)."""
        if not self.store.break_glass_on():
            return 0
        now = self.clock()
        logins = self.store.recent_logins(now - break_glass.LOOK_BACK, now - break_glass.SETTLE)
        if not logins:
            return 0
        try:
            uses_radius = self.radius.radius_devices(now - break_glass.RADIUS_SEEN)
            logins = [l for l in logins if l["device_ip"] in uses_radius]
            if not logins:
                return 0
            since = min(l["at"] for l in logins) - break_glass.WINDOW
            accepts = [(u, ip, t) for u, ip, t, _ in
                       self.radius.accepted_logins(since, {l["device_ip"] for l in logins}, "", None)]
        except Unavailable:
            logger.warning("Break-glass check: RADIUS could not be read; trying again next minute")
            return 0
        found = break_glass.unmatched(logins, accepts)
        new = self.store.record_break_glass(found) if found else 0
        if new:
            logger.warning("Break-glass: %s device login(s) without RADIUS", new)
        return new

    def break_glass(self, limit=50, *, separate_users=()):
        """Open logins, newest first. The dashboard can request a second, independently limited group."""
        rows, total = self.store.open_break_glass(limit, exclude_users=separate_users)
        separate, count = self.store.open_break_glass(limit, only_users=separate_users) if separate_users else ([], 0)
        name_of = self.namer() if rows or separate else None

        def named(items):
            return [{**r, "name": name_of(r["device_ip"])} for r in items]

        result = {"count": total, "rows": named(rows)}
        if separate_users:
            result["separate"] = {"users": separate_users, "count": count, "rows": named(separate)}
        return result

    def break_glass_notice(self):
        """The top-bar notification card (None when there is nothing open)."""
        return break_glass.notice(self.break_glass(500)["rows"])

    def acknowledge_break_glass(self, row_id, username):
        return self.store.acknowledge_break_glass(row_id, username)

    # ---------- Authentication Audit ----------
    def fill_login_sources(self, logins):
        """Authentication Audit rows whose device sent no Calling-Station-Id (Huawei, for one) get the address the
        user came from out of that device's syslog (rules.login_source). Rows: dicts with username, nas_ip,
        authdate (aware) and from_ip; changed in place, "from_syslog" set on the rows filled."""
        need = [r for r in logins if not r.get("from_ip") and r.get("authdate") and r.get("nas_ip")
                and r.get("username")]
        if not need:
            return
        times = [r["authdate"] for r in need]
        try:
            lines = self.store.login_lines({r["nas_ip"] for r in need}, {r["username"] for r in need},
                                           min(times) - rules.FROM_BEFORE, max(times) + rules.FROM_AFTER)
        except Unavailable:
            logger.warning("Authentication Audit: Session Log could not be read for the From column")
            return
        found = {}
        for user, ip, t, src, kind in lines:
            src = rules.user_source(src)
            if src:
                found.setdefault((user.casefold(), ip), []).append((t, src, kind))
        for r in need:
            src = rules.login_source(r, found.get((r["username"].casefold(), r["nas_ip"]), ()))
            if src:
                r["from_ip"], r["from_syslog"] = src, True
