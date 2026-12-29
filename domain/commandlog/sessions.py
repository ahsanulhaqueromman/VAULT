"""Session Log: events -> sessions. Pure rules, no database: who was on which device, from when to when, from
which address, and what they did.

An event is a dict: ts (aware datetime), username, device_ip, kind ("login", "logout", "command", "change",
"login-failed"), command, source_ip, result, id; RADIUS rows also have radius=True and, for an accounting
Stop, started (the accounting session's start). application/commandlog/use_cases.py reads the events from
the database and RADIUS and hands them to assemble().
"""
import re
from collections import OrderedDict
from datetime import timedelta

from domain.commandlog.radius_events import nearest_login
from domain.commandlog.syslog_parsers import AUTOSAVE_VENDORS, change_state, classify_change, command_mode

SESSION_GAP = timedelta(minutes=30)      # this long without activity (and no logout) = the next action is a new session
SAME_MOMENT = timedelta(seconds=15)     # potential copies of one login/logout; an intervening boundary wins
OPEN_FOR = timedelta(minutes=5)        # no logout and active this recently = shown as "Active"
REFUSED_CLOSE = timedelta(minutes=2)   # a disconnect this soon after a refused login is that connection closing


# commands that can take a device down or wipe what it holds (Cisco / Huawei / Juniper / FortiGate / MikroTik);
# shown in red in the Session Log so they are not missed among the other commands
RISKY = re.compile(
    r"^\s*(?:do\s+)?(?:reload|reboot|erase|format|delete|factory-reset|reset\s+saved-configuration|"
    r"reset\s+factory|request\s+system\s+(?:reboot|halt|zeroize|power-off)|"
    r"execute\s+(?:reboot|shutdown|factory-?reset|formatlogdisk)|system\s+(?:reset|reboot)|"
    r"write\s+erase|clear\s+configuration|undo\s+(?:startup|saved)|shutdown\s+system)\b", re.I)


def new_session(username, device_ip, start, login):
    return {"username": username, "device_ip": device_ip, "start": start, "login_seen": login, "end": None,
            "last": start, "source_ip": "", "events": [], "changes": 0, "commands": 0, "mode_commands": 0, "failed": False,
            "closed": False, "logins": [start] if login and start else []}


def _radius_stop(out, cur, e, login_times, login_sessions, inferred):
    """Close the matching login, not whichever connection is currently newest.

    Accounting timestamps are indexed as the events are read; a busy account no
    longer rescans all preceding sessions for every Stop. A Stop with a known start
    but no login still supplies enough evidence for a closed inferred session.
    """
    started = e.get("started")
    which = nearest_login(started, login_times)
    if which is not None:
        s = login_sessions[which]
        if s["logins"][-1] - login_times[which] <= SAME_MOMENT:
            if not s["closed"]:
                s.update(end=e["ts"], last=e["ts"], closed=True)
                s["source_ip"] = s["source_ip"] or e["source_ip"]
            return s
        return None
    if started is not None and started in inferred:
        return
    if cur and not cur["closed"] and (started is None or not cur["logins"] and started <= cur["start"]):
        cur.update(end=e["ts"], last=e["ts"], closed=True)
        if started is not None:
            cur["start"] = started
            inferred.add(started)
        return cur
    elif started is not None and started <= e["ts"]:
        session = new_session(e["username"], e["device_ip"], started, False)
        session.update(end=e["ts"], last=e["ts"], closed=True, source_ip=e["source_ip"])
        out.append(session)
        inferred.add(started)
        return session


def _matched_held_times(items, starts):
    times = [e["ts"] for e in items if e["kind"] == "login"]
    return {times[i] for start in starts if (i := nearest_login(start, times)) is not None}


def build(items, held_starts=(), *, held_matches=None):
    """items of ONE user on ONE device/source, oldest first -> sessions.

    Duplicate syslog/RADIUS observations without an intervening logout belong to
    one login. Distinct RADIUS accepts and explicit logout boundaries must not be
    collapsed merely because they are close together. A WebFig-style refresh with
    overlapping accounting Stop may keep an empty logical session continuous.
    """
    if held_matches is None:
        held_matches = _matched_held_times(items, held_starts)
    out, cur, refused, recent_radius_close = [], None, None, None
    login_times, login_sessions = [], []
    inferred = set()
    # A refresh logs in again before stopping the preceding accounting session.
    # Pre-index Stops by the nearest *RADIUS* login so the exceptional coalescing
    # rule does not mistake an arbitrary later login (up to 30m) for a refresh.
    accepts = [e["ts"] for e in items if e["kind"] == "login" and e.get("radius")]
    all_logins = [e["ts"] for e in items if e["kind"] == "login"]
    stop_time, confirmed_until = {}, {}
    for e in items:
        if e["kind"] == "logout" and e.get("radius"):
            match = nearest_login(e.get("started"), accepts, before=e["ts"])
            if match is not None:
                start = accepts[match]
                stop_time[start] = min(stop_time.get(start, e["ts"]), e["ts"])
            match = nearest_login(e.get("started"), all_logins, before=e["ts"])
            if match is not None:
                start = all_logins[match]
                confirmed_until[start] = min(confirmed_until.get(start, e["ts"]), e["ts"])

    def record_login(session, event):
        t = event["ts"]
        login_times.append(t)
        login_sessions.append(session)
        session["last"] = t
        if event.get("radius"):
            session["radius_login"] = t
        else:
            session["syslog_login"] = t
        if t in confirmed_until:
            session["accounting_until"] = max(session.get("accounting_until", t), confirmed_until[t])
        if t in held_matches:
            session["held_latest"] = t
        session["source_ip"] = session["source_ip"] or event["source_ip"]

    for e in items:
        t, kind = e["ts"], e["kind"]
        if kind == "login-failed":
            refused = t                 # refused logins are not sessions (they are on Authentication Audit)
            continue
        if kind == "login":
            duplicate = False
            if cur and not cur["closed"] and cur["logins"]:
                previous = cur.get("radius_login")
                if e.get("radius") and previous is not None and previous != t:
                    # A second Access-Accept is real evidence of another login.
                    # Preserve the existing logical WebFig refresh behavior only
                    # for a longer (not rapid) overlap with its old Stop.
                    stop = stop_time.get(previous)
                    duplicate = (not cur["events"] and SAME_MOMENT < t - previous <= SESSION_GAP
                                 and stop is not None and t <= stop <= t + SAME_MOMENT and not _held_open(cur))
                else:
                    # The RADIUS and device copies may straddle an immediate command.
                    other = cur.get("syslog_login" if e.get("radius") else "radius_login")
                    cross_source = other is not None and t - other <= SAME_MOMENT
                    duplicate = (t - cur["logins"][-1] <= SAME_MOMENT and (not cur["events"] or cross_source))
            if duplicate:
                cur["login_seen"] = True
                cur["logins"].append(t)
                record_login(cur, e)
                continue
            if cur and not cur["closed"] and not _held_open(cur):
                cur["superseded"] = True
            cur = new_session(e["username"], e["device_ip"], t, True)
            record_login(cur, e)
            out.append(cur)
            refused = None
            continue
        if kind == "logout":
            if e.get("radius"):
                matched = _radius_stop(out, cur, e, login_times, login_sessions, inferred)
                if matched is not None:
                    recent_radius_close = (t, matched)
                continue
            # The previous accounting Stop can precede a slow device's duplicate
            # logout line, even after a new Login. Only prefer such a duplicate
            # when the current login has its own, later accounting Stop and the
            # device line is nearer the previous Stop. Otherwise preserve the
            # device logout as an independent boundary instead of guessing.
            if recent_radius_close and cur and not cur["closed"] and cur.get("accounting_until"):
                previous_stop, previous = recent_radius_close
                if (previous is not cur and not previous.get("syslog_logout")
                        and timedelta(0) <= t - previous_stop <= SAME_MOMENT
                        and t - previous_stop < abs(cur["accounting_until"] - t)):
                    previous["syslog_logout"] = t
                    previous["source_ip"] = previous["source_ip"] or e["source_ip"]
                    continue
            if cur and cur["closed"] and cur["end"] and t - cur["end"] <= SAME_MOMENT:
                cur["source_ip"] = cur["source_ip"] or e["source_ip"]
                cur["syslog_logout"] = t
                continue
            if (not cur or cur["closed"]) and refused and timedelta(0) <= t - refused <= REFUSED_CLOSE:
                continue
            if not cur or cur["closed"] or (not cur["login_seen"] and t - cur["last"] > SESSION_GAP):
                cur = new_session(e["username"], e["device_ip"], None, False)
                out.append(cur)
            cur.update(end=t, last=t, closed=True, syslog_logout=t)
            cur["source_ip"] = cur["source_ip"] or e["source_ip"]
            continue
        if not cur or cur["closed"] or (t - cur["last"] > SESSION_GAP and not _held_open(cur)
                                       and t > cur.get("accounting_until", cur["last"])):
            cur = new_session(e["username"], e["device_ip"], t, False)
            out.append(cur)
        counted = True
        # Reclassify only derived report events; do not rewrite original audit rows.
        mode = command_mode(e.get("command"), e.get("vendor")) if kind in ("change", "command") else ""
        if mode:
            e = {**e, "kind": "command", "mode_action": mode}
            if mode == "config-entry":
                e["config_mode"] = True
            kind = "command"
        if kind == "change":
            what = classify_change(cur.setdefault("save_state", {}), t, e.get("vendor", ""), e["command"], e["result"])
            if what != "change":
                # a save (write memory / save / commit), a line the save writes itself, or the answer to its
                # [Y/N] prompt: shown in the session, never counted as a change
                cur["events"].append({**e, "save": what})
                cur["last"] = t
                cur["source_ip"] = cur["source_ip"] or e["source_ip"]
                continue
            if e["command"].startswith("configuration finished"):
                # Cisco sends this whenever configuration mode is left, changed or not. Where the device also
                # logs each configuration command, one that follows no command of its own changed nothing.
                if cur.get("real") and not cur.get("pending"):
                    e = {**e, "kind": "command", "command": "left configuration mode (nothing changed)", "mode_action": "mode-exit"}
                    kind = "command"
                else:
                    cur["pending"] = 0
                    counted = not cur.get("real")       # the end of changes already counted, not one more change
            else:
                cur["real"] = True
                cur["pending"] = cur.get("pending", 0) + 1
        cur["events"].append(e)
        cur["last"] = t
        if counted:
            cur["changes" if kind == "change" else "commands"] += 1
            if kind == "command" and e.get("mode_action"):
                cur["mode_commands"] += 1
        cur["source_ip"] = cur["source_ip"] or e["source_ip"]
    return sorted(out, key=lambda session: session["start"] or session["last"])


def split_by_source(items, held_starts=()):
    """items of ONE user on ONE device, oldest first -> one list per address the user came from, so several
    people sharing one account (same user name, different addresses, at the same time) get a session each
    instead of one merged session. Events that carry no address (RADIUS rows, Cisco command lines) follow the
    login they sit next to, else whichever address was heard from last. One address or none: left as it is.

    A login without an address (a RADIUS row whose device sends no Calling-Station-Id, on any vendor) belongs to
    the address that logged in at the same moment, else to the address of the next action after it: the user
    who just logged in is the one who acts next. Never to an address that went quiet long ago and never logged
    out - that made one login show as two sessions (an empty one, and one starting at the first command).
    A RADIUS Stop follows the login it ends."""
    real = [e for e in items if e["kind"] != "login-failed"]
    accounting = [(e["started"], e["source_ip"]) for e in real if e["kind"] == "logout"
                  and e.get("started") is not None and e["source_ip"]]
    accounting.extend((started, source) for started, source in held_starts if started is not None and source)
    logins = [(e["ts"], e["source_ip"]) for e in real if e["kind"] == "login" and e["source_ip"]]
    # The accounting start can supply an address even when neither Access-Accept
    # nor any command has Calling-Station-Id. Otherwise the Stop could go to a
    # different stream and make one actual session appear twice.
    logins.extend(accounting)
    logins.sort()
    sources = {e["source_ip"] for e in real if e["source_ip"]} | {source for _, source in accounting}
    if not sources:
        return [items]
    addressed_login_times = [t for t, _ in logins]
    # for each event, the next event after it that carries an address: (time, address)
    following, after = [None] * len(items), None
    for i in range(len(items) - 1, -1, -1):
        following[i] = after
        e = items[i]
        if e["source_ip"] and e["kind"] not in ("login-failed", "logout"):
            after = (e["ts"], e["source_ip"])
    # Ordered by latest activity, so discarding stale addresses and finding the
    # newest is amortized O(1) even for thousands of simultaneous sources.
    streams, active, last = {}, OrderedDict(), ""
    login_src, login_times = [], []
    logins_by_source, latest_boundary = {}, {}
    for i, e in enumerate(items):
        src = e["source_ip"]
        if not src and e["kind"] == "login":
            nearest = nearest_login(e["ts"], addressed_login_times)
            nxt = following[i]
            if nearest is not None:
                src = logins[nearest][1]
            elif nxt and nxt[0] - e["ts"] <= SESSION_GAP:
                src = nxt[1]
            if src:
                e = {**e, "source_ip": src}
        unresolved_stop = False
        if not src and e["kind"] == "logout" and e.get("started") is not None:
            which = nearest_login(e["started"], login_times)
            src = login_src[which] if which is not None else ""
            unresolved_stop = not src and len(sources) > 1
        if not src and not unresolved_stop:
            while active and e["ts"] - next(iter(active.values())) > SESSION_GAP:
                active.popitem(last=False)
            if len(active) > 1 and e["kind"] in ("command", "change"):
                # Keep every command, but do not attribute it to an arbitrary active
                # source when several people share this account on this device.
                e = {**e, "ambiguous_source": True}
            else:
                src = next(reversed(active)) if active else last or (next(iter(sources)) if len(sources) == 1 else "")
        if e["kind"] == "login":
            login_times.append(e["ts"])
            login_src.append(src)
            logins_by_source.setdefault(src, []).append(e["ts"])
            previous = latest_boundary.get(src)
            if e.get("radius") or src not in active or previous is None or e["ts"] - previous > SAME_MOMENT:
                latest_boundary[src] = e["ts"]
        if src and e["kind"] != "login-failed":
            stale_stop = False
            if e["kind"] == "logout":
                if e.get("radius") and e.get("started") is not None:
                    times = logins_by_source.get(src, ())
                    match = nearest_login(e["started"], times)
                    stale_stop = (match is not None and times[match] < latest_boundary.get(src, times[match]))
                if not stale_stop:
                    active.pop(src, None)
            else:
                active[src] = e["ts"]
                active.move_to_end(src)
            if not stale_stop:
                last = src
        stream = None if e.get("ambiguous_source") else src
        streams.setdefault(stream, []).append(e)
    return list(streams.values())


def saved_state(session, save_known=None):
    """Were this session's configuration changes saved on the device? None when it changed nothing, or when the
    device does not report its saves (save_known: the addresses that do; None = every device); else True when a
    save (save / write memory / commit) came after its last real change, or the vendor saves every change on its
    own. Same rule as Backup on configuration change (syslog_parsers.change_state)."""
    ip = session["device_ip"]
    rows = [(ip, e["ts"], e.get("vendor", ""), e["command"], e["result"])
            for e in session["events"] if e["kind"] == "change"]
    real, saved, autosave = change_state(rows)
    if not real.get(ip):
        return None
    if ip in autosave or any((r[2] or "").lower() in AUTOSAVE_VENDORS for r in rows):
        return True
    if save_known is not None and ip not in save_known:
        return None
    return saved.get(ip) is not None and saved[ip] >= real[ip][-1]


def _held_open(session):
    """Only an accounting start assigned to this login may keep it active."""
    held = session.get("held_latest")
    return held is not None and bool(session["logins"]) and session["logins"][-1] - held <= SAME_MOMENT


def _build_group(items, starts):
    parts = split_by_source(items, starts)
    if not starts:
        return [s for part in parts for s in build(part, held_matches=set())]
    all_candidates, by_source = [], {}
    for i, part in enumerate(parts):
        # split_by_source routes a source-less login to its inferred stream.
        # A real address in that stream is useful for accounting rows that know theirs.
        source = next((e["source_ip"] for e in part if e["source_ip"]), "")
        for e in part:
            if e["kind"] != "login":
                continue
            row = (e["ts"], i)
            all_candidates.append(row)
            by_source.setdefault(source, []).append(row)

    def index(rows):
        rows.sort()
        return [t for t, _ in rows], rows

    all_index = index(all_candidates)
    source_indexes = {source: index(rows) for source, rows in by_source.items()}
    matched = {}
    for start, source in starts:
        times, rows = source_indexes.get(source, source_indexes.get("", ((), ()))) if source else all_index
        nearest = nearest_login(start, times)
        if nearest is not None:
            t, part = rows[nearest]
            matched.setdefault(part, set()).add(t)
    return [s for i, part in enumerate(parts) for s in build(part, held_matches=matched.get(i, set()))]


def assemble(events, since, now, q="", name_of=lambda ip: "", limit=500, with_events=False, online=(),
             save_known=None):
    """events (oldest first) -> (sessions, totals): the sessions active in the period that began at `since`,
    "Active" ones first, then newest first; at most `limit`. q matches user, device address or name, the
    user's address or a command. name_of(device_ip) gives the device name.
    online: [(username, device ip, accounting start[, source ip])] of the sessions RADIUS accounting still holds open; a
    session whose login is one of them stays "Active" however long the user is idle.
    save_known: the devices that report their configuration saves (see saved_state); None = every device."""
    held = {}
    for username, ip, started, *source in online:
        held.setdefault((username.casefold(), ip), []).append((started, source[0] if source else ""))
    groups = {}
    for e in events:
        groups.setdefault((e["username"].casefold(), e["device_ip"]), []).append(e)
    found = [s for key, items in groups.items() for s in _build_group(items, held.get(key, ()))]
    q = (q or "").strip().lower()[:100]
    out = []
    key_counts = {}
    for s in found:
        held_open = (not s["closed"] and not s.get("superseded") and
                     _held_open(s))
        if (s["end"] or s["last"]) < since and not held_open:
            continue                    # over before the period began (read only to find logins)
        s["device"] = name_of(s["device_ip"])
        if q and not (q in s["username"].lower() or q in s["device_ip"] or q in s["device"].lower()
                      or q in s["source_ip"] or any(q in e["command"].lower() for e in s["events"])):
            continue
        last = s["end"] or s["last"]
        if s["events"] and s["events"][0].get("ambiguous_source"):
            s["status"] = "unmatched"
        elif s["closed"]:
            s["status"] = "closed"
        else:
            open_now = now - last <= OPEN_FOR or held_open
            s["status"] = "active" if open_now and not s.get("superseded") else "no-logout"
        s["duration"] = max(0, int((last - s["start"]).total_seconds())) if s["start"] and last else None
        for e in s["events"]:
            e["risky"] = bool(RISKY.search(e["command"] or ""))
        s["risky"] = sum(e["risky"] for e in s["events"])
        s["saved"] = saved_state(s, save_known)
        # Simultaneous connections can share the same timestamp, account and router.
        key = f'{s["username"]}|{s["device_ip"]}|{(s["start"] or last).isoformat()}'
        key_counts[key] = key_counts.get(key, 0) + 1
        s["key"] = key if key_counts[key] == 1 else f"{key}|{key_counts[key]}"
        out.append(s)
    # sessions still open ("Active") first, then newest login first (a session whose login was not seen
    # counts from its first action)
    out.sort(key=lambda s: (s["status"] == "active", s["start"] or s["last"]), reverse=True)
    totals = {"sessions": len(out),
              "users": len({s["username"].casefold() for s in out}), "devices": len({s["device_ip"] for s in out}),
              "changes": sum(s["changes"] for s in out), "commands": sum(s["commands"] for s in out),
              "mode_commands": sum(s["mode_commands"] for s in out),
              "active": sum(1 for s in out if s["status"] == "active"),
              "risky": sum(s["risky"] for s in out)}
    out = out[:limit]
    for s in out:
        s["event_count"] = len(s["events"])
        if not with_events:
            s["events"] = []
        s.pop("closed", None)
        s.pop("superseded", None)
        s.pop("real", None)
        s.pop("pending", None)
        s.pop("logins", None)
        s.pop("save_state", None)
        s.pop("radius_login", None)
        s.pop("syslog_login", None)
        s.pop("syslog_logout", None)
        s.pop("accounting_until", None)
        s.pop("held_latest", None)
    return out, totals
