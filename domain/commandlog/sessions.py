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
from domain.commandlog.syslog_parsers import newest_saves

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
            "last": start, "source_ip": "", "events": [], "changes": 0, "commands": 0, "failed": False,
            "closed": False, "logins": [start] if login and start else []}


def _radius_stop(out, cur, e):
    """A RADIUS accounting Stop ends the session of the login it began with - not simply the one open now: a
    MikroTik WebFig refresh or Winbox reconnect logs in again and only then stops the previous session, and that
    Stop must not close the new one. A Stop whose start is unknown, or that matches no login seen, ends the open
    session only when its login was not seen (it began before the period)."""
    started = e.get("started")
    logins = [(t, s, i == len(s["logins"]) - 1) for s in out for i, t in enumerate(s["logins"])]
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


def build(items):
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
            if not cur or cur["closed"] or t - cur["last"] > SESSION_GAP:
                cur = new_session(e["username"], e["device_ip"], None, False)   # began before the period / not seen
                out.append(cur)
            cur.update(end=t, last=t, closed=True)
            cur["source_ip"] = cur["source_ip"] or e["source_ip"]
            continue
        if not cur or cur["closed"] or t - cur["last"] > SESSION_GAP:
            cur = new_session(e["username"], e["device_ip"], t, False)
            out.append(cur)
        counted = True
        if kind == "change":
            if e["command"].startswith("configuration finished"):
                # Cisco sends this whenever configuration mode is left, changed or not. Where the device also
                # logs each configuration command, one that follows no command of its own changed nothing.
                if cur.get("real") and not cur.get("pending"):
                    e = {**e, "kind": "command", "command": "left configuration mode (nothing changed)"}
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
            src = max(fresh, key=fresh.get) if fresh else last
        if e["kind"] == "login":
            login_src.append((e["ts"], src))
        if src and e["kind"] != "login-failed":
            last = src
            if e["kind"] == "logout":
                active.pop(src, None)
            else:
                active[src] = e["ts"]
        streams.setdefault(src, []).append(e)
    return list(streams.values())


def saved_state(session):
    """Were this session's configuration changes saved on the device? None when it changed nothing; else True
    when a save (save / write memory / commit, or a vendor that saves every change) came after its last change,
    by the same rule as Backup on configuration change (syslog_parsers.newest_saves)."""
    changes = [e for e in session["events"] if e["kind"] == "change"]
    if not changes:
        return None
    ip = session["device_ip"]
    saved_to = newest_saves((ip, e["ts"], e.get("vendor", ""), e["command"], e["result"]) for e in changes).get(ip)
    return saved_to is not None and saved_to >= changes[-1]["ts"]


def assemble(events, since, now, q="", name_of=lambda ip: "", limit=500, with_events=False):
    """events (oldest first) -> (sessions, totals): the sessions active in the period that began at `since`,
    "Active" ones first, then newest first; at most `limit`. q matches user, device address or name, the
    user's address or a command. name_of(device_ip) gives the device name."""
    groups = {}
    for e in events:
        groups.setdefault((e["username"], e["device_ip"]), []).append(e)
    found = [s for items in groups.values() for part in split_by_source(items) for s in build(part)]
    q = (q or "").strip().lower()[:100]
    out = []
    for s in found:
        if (s["end"] or s["last"]) < since:
            continue                    # over before the period began (read only to find logins)
        s["device"] = name_of(s["device_ip"])
        if q and not (q in s["username"].lower() or q in s["device_ip"] or q in s["device"].lower()
                      or q in s["source_ip"] or any(q in e["command"].lower() for e in s["events"])):
            continue
        last = s["end"] or s["last"]
        if s["closed"]:
            s["status"] = "closed"
        else:
            s["status"] = "active" if now - last <= OPEN_FOR and not s.get("superseded") else "no-logout"
        s["duration"] = int((last - s["start"]).total_seconds()) if s["start"] and last else None
        for e in s["events"]:
            e["risky"] = bool(RISKY.search(e["command"] or ""))
        s["risky"] = sum(e["risky"] for e in s["events"])
        s["saved"] = saved_state(s)
        s["key"] = f'{s["username"]}|{s["device_ip"]}|{(s["start"] or last).isoformat()}'
        out.append(s)
    # sessions still open ("Active") first, then newest login first (a session whose login was not seen
    # counts from its first action)
    out.sort(key=lambda s: (s["status"] == "active", s["start"] or s["last"]), reverse=True)
    totals = {"sessions": len(out),
              "users": len({s["username"] for s in out}), "devices": len({s["device_ip"] for s in out}),
              "changes": sum(s["changes"] for s in out), "commands": sum(s["commands"] for s in out),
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
    return out, totals
