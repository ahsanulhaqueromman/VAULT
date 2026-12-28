"""Session Log: events -> sessions. Pure rules, no database: who was on which device, from when to when, from
which address, and what they did.

An event is a dict: ts (aware datetime), username, device_ip, kind ("login", "logout", "command", "change",
"login-failed"), command, source_ip, result, id; RADIUS rows also have radius=True and, for an accounting
Stop, started (the accounting session's start). application/commandlog/use_cases.py reads the events from
the database and RADIUS and hands them to assemble().
"""
import re
from datetime import timedelta

from domain.commandlog.radius_events import login_of
from domain.commandlog.syslog_parsers import AUTOSAVE_VENDORS, change_state, classify_change, command_mode

SESSION_GAP = timedelta(minutes=30)      # this long without activity (and no logout) = the next action is a new session
SAME_MOMENT = timedelta(seconds=15)      # two login (or logout) messages this close are the same login (or logout)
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


def _radius_stop(out, cur, e):
    """A RADIUS accounting Stop ends the session of the login it began with - not simply the one open now: a
    MikroTik WebFig refresh or Winbox reconnect logs in again and only then stops the previous session, and that
    Stop must not close the new one. A Stop whose start is unknown, or that matches no login seen, ends the open
    session only when its login was not seen (it began before the period)."""
    started = e.get("started")
    # One login is often reported more than once (the RADIUS Access-Accept, and the device's own syslog login
    # line or lines): every copy within SAME_MOMENT of the session's newest login is that newest login, so a Stop
    # whose start is nearest the RADIUS copy still ends the session.
    logins = [(t, s, s["logins"][-1] - t <= SAME_MOMENT) for s in out for t in s["logins"]]
    which = login_of(started, [t for t, _, _ in logins])
    if which is not None:
        _, s, latest = logins[which]
        if latest and not s["closed"]:
            s.update(end=e["ts"], closed=True)
            if s is cur:
                s["last"] = e["ts"]
        return                      # the Stop of an earlier login of this session, or of one already closed
    if cur and not cur["closed"] and (started is None or not cur["logins"]):
        cur.update(end=e["ts"], last=e["ts"], closed=True)


def build(items, held_starts=()):
    """items of ONE user on ONE device, oldest first -> sessions. See SESSION_GAP / SAME_MOMENT."""
    out, cur, refused = [], None, None
    for e in items:
        t, kind = e["ts"], e["kind"]
        if kind == "login-failed":
            refused = t                 # refused logins are not sessions (they are on Authentication Audit)
            continue
        if kind == "login":
            if cur and not cur["closed"] and not cur["events"] and t - cur["last"] <= SESSION_GAP:
                cur["last"] = t                       # the same login reported twice (RADIUS + syslog, repeats)
                cur["login_seen"] = True
                cur["logins"].append(t)
                cur["source_ip"] = cur["source_ip"] or e["source_ip"]
                continue
            if cur and not cur["closed"]:
                cur["superseded"] = True              # a new login by the same user on the same device: the old one is over
            cur = new_session(e["username"], e["device_ip"], t, True)
            cur["source_ip"] = e["source_ip"]
            out.append(cur)
            continue
        if kind == "logout":
            if e.get("radius"):     # RADIUS accounting Stop: ends the session of the login it belongs to
                _radius_stop(out, cur, e)
                continue
            if cur and cur["closed"] and cur["end"] and t - cur["end"] <= SAME_MOMENT:
                cur["source_ip"] = cur["source_ip"] or e["source_ip"]     # the same logout reported twice
                continue
            if (not cur or cur["closed"]) and refused and timedelta(0) <= t - refused <= REFUSED_CLOSE:
                continue    # the refused connection closing (Cisco SSH2_CLOSE after a failed login): no session
            if not cur or cur["closed"] or (t - cur["last"] > SESSION_GAP and not _held_open(cur, held_starts)):
                cur = new_session(e["username"], e["device_ip"], None, False)   # began before the period / not seen
                out.append(cur)
            cur.update(end=t, last=t, closed=True)
            cur["source_ip"] = cur["source_ip"] or e["source_ip"]
            continue
        if not cur or cur["closed"] or (t - cur["last"] > SESSION_GAP and not _held_open(cur, held_starts)):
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
    return out


def split_by_source(items):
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
    if len({e["source_ip"] for e in real if e["source_ip"]}) < 2:
        return [items]
    logins = [(e["ts"], e["source_ip"]) for e in real if e["kind"] == "login" and e["source_ip"]]
    # for each event, the next event after it that carries an address: (time, address)
    following, after = [None] * len(items), None
    for i in range(len(items) - 1, -1, -1):
        following[i] = after
        e = items[i]
        if e["source_ip"] and e["kind"] not in ("login-failed", "logout"):
            after = (e["ts"], e["source_ip"])
    streams, active, last = {}, {}, ""      # active: address -> time of its latest event, while it is logged in
    login_src = []                          # (login time, address it was given)
    for i, e in enumerate(items):
        src = e["source_ip"]
        if not src and e["kind"] == "login":
            near = [(abs((e["ts"] - t).total_seconds()), s) for t, s in logins]
            near = [n for n in near if n[0] <= 120]
            nxt = following[i]
            if near:
                src = min(near)[1]
            elif nxt and nxt[0] - e["ts"] <= SESSION_GAP:
                src = nxt[1]
        if not src and e["kind"] == "logout" and e.get("started") is not None:
            which = login_of(e["started"], [t for t, _ in login_src])
            src = login_src[which][1] if which is not None else ""
        if not src:
            fresh = {s: t for s, t in active.items() if e["ts"] - t <= SESSION_GAP}
            if len(fresh) > 1 and e["kind"] in ("command", "change"):
                # Keep every command, but do not attribute it to an arbitrary active
                # source when several people share this account on this device.
                e = {**e, "ambiguous_source": True}
            else:
                src = max(fresh, key=fresh.get) if fresh else last
        if e["kind"] == "login":
            login_src.append((e["ts"], src))
        if src and e["kind"] != "login-failed":
            last = src
            if e["kind"] == "logout":
                active.pop(src, None)
            else:
                active[src] = e["ts"]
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


def _held_open(session, starts):
    """Is the newest login of this session one that RADIUS accounting still holds open (no Stop yet)?"""
    logins = session["logins"]
    if not logins:
        return False
    newest = [t for t in logins if logins[-1] - t <= SAME_MOMENT]
    return any(login_of(started, newest) is not None for started in starts)


def assemble(events, since, now, q="", name_of=lambda ip: "", limit=500, with_events=False, online=(),
             save_known=None):
    """events (oldest first) -> (sessions, totals): the sessions active in the period that began at `since`,
    "Active" ones first, then newest first; at most `limit`. q matches user, device address or name, the
    user's address or a command. name_of(device_ip) gives the device name.
    online: [(username, device ip, accounting start)] of the sessions RADIUS accounting still holds open; a
    session whose login is one of them stays "Active" however long the user is idle.
    save_known: the devices that report their configuration saves (see saved_state); None = every device."""
    held = {}
    for username, ip, started in online:
        held.setdefault((username.casefold(), ip), []).append(started)
    groups = {}
    for e in events:
        groups.setdefault((e["username"].casefold(), e["device_ip"]), []).append(e)
    found = [s for key, items in groups.items() for part in split_by_source(items)
             for s in build(part, held.get(key, ()))]
    q = (q or "").strip().lower()[:100]
    out = []
    key_counts = {}
    for s in found:
        held_open = (not s["closed"] and not s.get("superseded") and
                     _held_open(s, held.get((s["username"].casefold(), s["device_ip"]), ())))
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
    return out, totals
