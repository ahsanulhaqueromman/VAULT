"""Session Log - the ports of domain/commandlog/ports.py: SessionLogStore on the CommandEvent / SyslogSource /
ReceiverState tables, RadiusLogins on the FreeRADIUS database. Rows leave as dicts and tuples, and a database that
cannot be read raises domain.shared.errors.Unavailable."""
from django.db import Error as DatabaseError
from django.db.models import Count, Exists, Max, OuterRef, Q
from django.db.models.functions import Lower, Upper

from domain.commandlog import rules, sessions as session_rules
from domain.commandlog.syslog_parsers import change_state, real_change_users, redact_command, saves_config
from domain.shared.errors import Unavailable
from infrastructure.commandlog.models import BreakGlassLogin, CommandEvent, HardwareAlarm, ReceiverState, SyslogSource
from infrastructure.commandlog import services
from infrastructure.commandlog.services import (DISMISSABLE, alarm_sound_on, dismiss_alarm, dismiss_note,
                                                hardware_alarms_on, silence_alarm, silence_all_alarms)
from infrastructure.devices import queries as devices
from infrastructure.radius import selectors as radius


def _between(since, until):
    rows = CommandEvent.objects.filter(received_at__gte=since)
    return rows.filter(received_at__lt=until) if until is not None else rows


class DjangoSessionLogStore:
    def history(self, since, until, q, kind, limit, name_of):
        # Session Log and its CSV export describe device sessions, not rejected authentication attempts.
        # Raw failed records remain available to Authentication Audit via login_lines.
        period = _between(since, until).exclude(kind="login-failed")
        totals = period.aggregate(total=Count("id"), changes=Count("id", filter=Q(kind="change")),
                                  commands=Count("id", filter=Q(kind="command")),
                                  logins=Count("id", filter=Q(kind="login")),
                                  failed=Count("id", filter=Q(kind="login-failed")),
                                  users=Count("username", distinct=True), devices=Count("device_ip", distinct=True))
        rows = period.filter(kind=kind) if kind else period
        if q:
            match = (Q(username__icontains=q) | Q(device_ip__icontains=q) | Q(source_ip__icontains=q) |
                     Q(command__icontains=q))
            # Limit matching events, never the device addresses eligible for a name match.
            addresses = rows.order_by().values_list("device_ip", flat=True).distinct()
            needle = q.lower()
            named = [ip for ip in addresses.iterator(chunk_size=2000) if needle in name_of(ip).lower()]
            if named:
                match |= Q(device_ip__in=named)
            rows = rows.filter(match)
        events = []
        for e in (rows.iterator(chunk_size=500) if q else rows[:limit]):
            command, device = redact_command(e.command), name_of(e.device_ip)
            # Older records may still contain credentials. Only match visible text.
            if q and not any(q.lower() in (v or "").lower() for v in
                             (e.username, e.device_ip, device, e.source_ip, command)):
                continue
            events.append({"id": e.id, "ts": e.received_at, "device_ip": e.device_ip, "device": device,
                           "username": e.username, "source_ip": rules.user_source(e.source_ip), "kind": e.kind,
                           "command": command, "result": e.result, "vendor": e.vendor})
            if len(events) >= limit:
                break
        top = list(period.filter(kind="change").order_by().values("username").annotate(n=Count("id"))
                   .order_by("-n")[:5])
        return {"totals": totals, "events": events, "top_changers": top}

    def session_usernames(self, since, until, device=""):
        rows = _between(since, until).exclude(kind="login-failed")
        if device:
            rows = rows.filter(device_ip=device)
        return dict(rows.order_by().values(user_key=Lower("username")).annotate(n=Count("id"))
                    .values_list("user_key", "n").iterator(chunk_size=1000))

    def session_events(self, since, until, user, device, limit):
        rows = _between(since, until)
        if isinstance(user, tuple):
            rows = rows.alias(account=Upper("username")).filter(account__in=[u.upper() for u in user])
        elif user or limit is None:
            rows = rows.filter(username__iexact=user)
        if device:
            rows = rows.filter(device_ip=device)
        fields = ("id", "received_at", "username", "device_ip", "kind", "command", "source_ip", "result", "vendor")
        # Failed sign-ins are audit records, not sessions. They cannot evict real session events.
        primary_rows = rows.exclude(kind="login-failed").order_by("-received_at", "-id").values(*fields)
        # An uncapped reconstruction is only used for a batch of exact identities in the report builder.
        # Database cursor chunks do not cut a session at an arbitrary event boundary.
        primary = list(primary_rows.iterator(chunk_size=1000) if limit is None else primary_rows[:limit + 1])
        truncated = limit is not None and len(primary) > limit
        if limit is not None:
            primary = primary[:limit]
        context = []
        logout_rows = [r for r in primary if r["kind"] == "logout"]
        if logout_rows:
            # Keep only refused attempts that could explain a retained logout, so the session builder
            # can still suppress refused-connection disconnects. Include case-insensitive user matches
            # and all source addresses; the builder resolves source attribution. Context has its own
            # bounded budget, independent of the actual session event budget.
            lower = min(r["received_at"] for r in logout_rows) - session_rules.REFUSED_CLOSE
            upper = max(r["received_at"] for r in logout_rows)
            logouts = _between(since, until).filter(
                kind="logout", username__iexact=OuterRef("username"), device_ip=OuterRef("device_ip"),
                received_at__gte=OuterRef("received_at"),
                received_at__lte=OuterRef("received_at") + session_rules.REFUSED_CLOSE)
            if limit is not None:
                logouts = logouts.filter(pk__in=[r["id"] for r in logout_rows])
            query = rows.filter(Exists(logouts), kind="login-failed", received_at__gte=lower, received_at__lte=upper)
            query = query.order_by("-received_at", "-id").values(*fields)
            if limit is None:
                context = query.iterator(chunk_size=1000)
            else:
                context = list(query[:limit + 1])
                truncated = truncated or len(context) > limit
                context = context[:limit]
        events = [{"id": r["id"], "ts": r["received_at"], "username": r["username"], "device_ip": r["device_ip"],
                   "kind": r["kind"], "command": redact_command(r["command"]), "result": r["result"],
                   "source_ip": rules.user_source(r["source_ip"]), "vendor": r["vendor"]}
                  for batch in (primary, context) for r in batch]
        events.sort(key=lambda e: (e["ts"], e["id"]))
        return events, truncated

    def last_changes(self, since):
        newest = (CommandEvent.objects.filter(kind="change", received_at__gte=since).order_by()
                  .values("device_ip").annotate(last=Max("id")).values("last"))
        return {ip: (ts, user) for ip, ts, user in
                CommandEvent.objects.filter(id__in=newest).values_list("device_ip", "received_at", "username")}

    def change_state(self, since, ips=None):
        """(real, saved, autosave) of the change events from `since` of the devices `ips` (None = every device)
        (domain.commandlog.syslog_parsers.change_state). Every change is read in the order received, so a save,
        the lines it writes itself and the answer to its prompt are told apart from a real change."""
        rows = CommandEvent.objects.filter(kind="change", received_at__gte=since)
        if ips is not None:
            rows = rows.filter(device_ip__in=list(ips))
        return change_state(rows
                            .order_by("id").values_list("device_ip", "received_at", "vendor", "command", "result")
                            .iterator())

    def real_change_users(self, since, ips=None):
        """{ip: username} of each device's newest real configuration change (excluding saves/echoes/replies)."""
        rows = CommandEvent.objects.filter(kind="change", received_at__gte=since)
        if ips is not None:
            rows = rows.filter(device_ip__in=list(ips))
        return real_change_users(
            rows.order_by("id")
            .values_list("device_ip", "received_at", "vendor", "command", "result", "username")
            .iterator()
        )

    def save_reporters(self, since):
        """Addresses of the devices that reported a configuration save (save / write memory / commit) since
        `since`: only for these does the Session Log say whether a session's changes were saved. A Cisco without
        the Device Setup EEM applet never reports its saves."""
        # Every device is looked at, in address order: a cut at N rows (unordered) used to leave out whole devices
        # on a large network. A device already known to save is skipped; the distinct rows are few per device.
        rows = (CommandEvent.objects.filter(kind="change", received_at__gte=since,
                                            command__iregex=r"^(do +)?(save|wr|write|copy|commit)")
                .values_list("device_ip", "vendor", "command", "result").distinct().order_by("device_ip"))
        found = set()
        for ip, vendor, command, result in rows.iterator(chunk_size=2000):
            if ip not in found and saves_config(vendor, command, result):
                found.add(ip)
        return found

    def syslog_devices(self):
        return set(SyslogSource.objects.values_list("ip", flat=True))

    def hostnames(self):
        return dict(SyslogSource.objects.exclude(hostname="").values_list("ip", "hostname").iterator())

    def receiver_state(self):
        row = ReceiverState.objects.filter(pk=1).values("heartbeat", "port", "rejected", "rejected_at",
                                                        "rejected_last_ip", "dropped").first()
        return dict(row) if row else None

    def source_page(self, allowed, number, size):
        rows = SyslogSource.objects.order_by("-last_seen", "-id")
        if allowed is not None:
            rows = rows.filter(ip__in=allowed)
        total = rows.count()
        pages = max(1, (total + size - 1) // size)
        number = max(1, min(number, pages))
        return self._sources(rows[(number - 1) * size:number * size]), {
            "total": total, "page": number, "pages": pages, "size": size}

    def syslog_sources(self, limit):
        return self._sources(SyslogSource.objects.order_by("-last_seen", "-id")[:limit])

    @staticmethod
    def _sources(rows):
        return [{"ip": s.ip, "first_seen": s.first_seen, "last_seen": s.last_seen, "received": s.received,
                 "recognized": s.recognized, "sample": redact_command(s.last_unrecognized, 500)}
                for s in rows]

    def dismiss_note(self, note):
        return note in DISMISSABLE and dismiss_note(note)

    def open_alarms(self, limit):
        if not hardware_alarms_on():                 # System Settings > Hardware alarms is off: none shown
            return [], 0
        from infrastructure.devices.operations import maintained
        rows = HardwareAlarm.objects.filter(cleared_at__isnull=True).exclude(
            device_ip__in=maintained().values("ip"))
        return ([{"id": a.id, "device_ip": a.device_ip, "kind": a.kind, "part": a.part, "text": a.text,
                  "first_at": a.first_at, "last_at": a.last_at, "count": a.count,
                  "silenced": a.silenced_at is not None, "silenced_by": a.silenced_by} for a in rows[:limit]],
                rows.count())

    def dismiss_alarm(self, alarm_id, username):
        return dismiss_alarm(alarm_id, username)

    def alarm_sound_on(self):
        return alarm_sound_on()

    def silence_alarm(self, alarm_id, username):
        return silence_alarm(alarm_id, username)

    def silence_all_alarms(self, username, kinds):
        return silence_all_alarms(username, kinds)

    # ---------- break-glass logins ----------
    def break_glass_on(self):
        return services.break_glass_on()

    def recent_logins(self, since, until):
        """Syslog logins between since and until not recorded as break-glass yet:
        [{id, username, device_ip, at, source_ip}], oldest first."""
        done = BreakGlassLogin.objects.filter(at__gte=since).values("event_id")
        rows = (CommandEvent.objects.filter(kind="login", received_at__gte=since, received_at__lt=until)
                .exclude(id__in=done).order_by("received_at")
                .values_list("id", "username", "device_ip", "received_at", "source_ip")[:5000])
        return [{"id": i, "username": u, "device_ip": ip, "at": t, "source_ip": s} for i, u, ip, t, s in rows]

    def record_break_glass(self, rows):
        return services.record_break_glass(rows)

    def open_break_glass(self, limit, *, only_users=(), exclude_users=()):
        if not services.break_glass_on():           # System Settings > Login without RADIUS is off: none shown
            return [], 0
        rows = BreakGlassLogin.objects.filter(acknowledged_at__isnull=True)
        # Split before counting and limiting so a busy account cannot crowd out other logins.
        if only_users or exclude_users:
            rows = rows.alias(account=Lower("username"))
            if only_users:
                rows = rows.filter(account__in=[u.lower() for u in only_users])
            if exclude_users:
                rows = rows.exclude(account__in=[u.lower() for u in exclude_users])
        return ([{"id": r.id, "device_ip": r.device_ip, "username": r.username, "source_ip": r.source_ip,
                  "at": r.at} for r in rows[:limit]], rows.count())

    def acknowledge_break_glass(self, row_id, username):
        return services.acknowledge_break_glass(row_id, username)

    def login_lines(self, devices_, usernames, since, until):
        try:
            folded = {u.casefold() for u in usernames if u}
            rows = (CommandEvent.objects
                    .annotate(_u_low=Lower("username"))
                    .filter(device_ip__in=set(devices_), _u_low__in=folded,
                            received_at__gte=since, received_at__lte=until)
                    .exclude(source_ip="").values_list("username", "device_ip", "received_at", "source_ip", "kind")
                    [:20000])
            return [(u, ip, t, src, kind) for u, ip, t, src, kind in rows]
        except DatabaseError as exc:
            raise Unavailable("The Session Log could not be read.") from exc


RADIUS_DOWN = "The RADIUS database is not reachable."


class DjangoRadiusLogins:
    def _read(self, fn, *args, **kwargs):
        try:
            return list(fn(*args, **kwargs))
        except DatabaseError as exc:
            raise Unavailable(RADIUS_DOWN) from exc

    def nas_addresses(self):
        return self._read(radius.nas_addresses)

    def report_usernames(self, since, until, nas_ips, *, open_since=None):
        try:
            return radius.session_report_usernames(since, until, nas_ips, open_since=open_since)
        except DatabaseError as exc:
            raise Unavailable(RADIUS_DOWN) from exc

    def accepted_logins(self, since, nas_ips, username, until, **kwargs):
        return self._read(radius.accepted_logins, since, nas_ips, username, until=until, **kwargs)

    def accounting_stops(self, since, nas_ips, username, until, usernames, **kwargs):
        return self._read(radius.accounting_stops, since, nas_ips, username, until=until, usernames=usernames, **kwargs)

    def accounting_stop_devices(self, since, until, nas_ips):
        return self._read(radius.accounting_stop_devices, since, until, nas_ips)

    def accounting_open(self, since, nas_ips, username, usernames, **kwargs):
        return self._read(radius.accounting_open, since, nas_ips, username, usernames=usernames, **kwargs)

    def radius_devices(self, since):
        return set(self._read(radius.radius_devices, since))

    def namer(self, hostnames):
        try:
            return radius.device_namer(hostnames)
        except DatabaseError:
            names = {**hostnames, **devices.names_by_ip()}
            return lambda ip: names.get(ip, "")
