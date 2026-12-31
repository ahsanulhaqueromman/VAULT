"""Turn one syslog message from a network device into a command-history event, or None.

Pure text work (no database): every vendor writes "who did what" in its own format, so each parser looks for
its own marker and returns a dict:

    {"vendor": "huawei", "kind": "command", "username": "shamim", "source_ip": "10.0.0.5",
     "command": "display interface brief", "result": ""}

kind is one of KINDS. A message that is not about a user (link up/down, OSPF, ...) returns None and is only
counted. Device-side settings that make each vendor send these lines: Device Setup > Command logging.
"""
import ipaddress
import re

from domain.backups.secret_masking import MASK, mask_line

KINDS = ("command", "change", "login", "logout", "login-failed")
MAX_COMMAND = 1000

# Commands that only look; mode and privilege transitions are classified separately.
READ_ONLY = re.compile(
    r"^(?:\?(?:\s|$)|(?:dis(?:p(?:l(?:a(?:y)?)?)?)?|(?:sho(?:w)?|sh(?=\s+\S))|ping|tracert|traceroute|trace|screen-length|terminal|"
    r"undo\s+terminal|monitor(?!\s+session\b|[- ]link\b)|top\s*$|clock\s+show|dir|more|less|cd|pwd|help|history|"
    r"/\s*(?:print|export|monitor)|print|export(?:\s+(?:terse|compact|verbose|hide-sensitive|show-sensitive))*$|"
    r"request\s+system\s+(?:storage|information)|file\s+show)\b)",
    re.I)
# Match complete entry commands. "configure replace", "enable secret" and similar
# changes must not be classified from their first word.
_CONFIG_MODE = re.compile(
    r"(?:sys(?:tem-view)?(?:\s+(?:immediately|exclusive))?|"
    r"conf(?:ig(?:ure)?)?(?:\s+(?:t|term|terminal|private|exclusive|"
    r"session(?:\s+[\w.-]+)?|\(from\s+[^()\r\n]+\)))?)", re.I)
_PRIVILEGE_MODE = re.compile(
    r"(?:diag(?:n(?:o(?:s(?:e)?)?)?)?|super(?:\s+\d+)?|en(?:a(?:b(?:l(?:e)?)?)?)?(?:\s+\d+)?)", re.I)
_FORTI_SECTION = re.compile(r"config\s+[\w.-]+(?:\s+[\w.-]+)*", re.I)


def is_config_mode(command, vendor=""):
    """Recognize entry into configuration mode, separate from privilege elevation."""
    text = (command or "").strip()
    if _CONFIG_MODE.fullmatch(text):
        return True
    vendor = (vendor or "").lower()
    if vendor == "juniper":
        # Junos edit [hierarchy] selects a configuration context, not a set/delete.
        # Do not mistake UI_CFG_AUDIT log text or compound commands for mode entry.
        return bool(re.fullmatch(r"edit(?:\s+[^;\r\n]+)?", text, re.I))
    return vendor == "fortinet" and bool(_FORTI_SECTION.fullmatch(text))


def command_mode(command, vendor=""):
    """A CLI transition, not proof of the resulting device or logout state.

    Exact forms matter: Fortinet's structured "Edit system.interface port1" is a
    change event; Junos "commit and-quit" applies configuration and is a save.
    Never infer a logout or a configuration depth from an unqualified quit/exit.
    """
    text = " ".join((command or "").strip().split())
    vendor = (vendor or "").lower()
    if is_config_mode(text, vendor):
        return "config-entry"
    if re.fullmatch(r"(?:quit|q|return|exit|end|logout)", text, re.I):
        return "mode-exit"
    if vendor in ("cisco", "bdcom", "vsol", "arista") and re.fullmatch(r"exit-address-family|exit-vrf|exit-all", text, re.I):
        return "mode-exit"
    if vendor == "juniper":
        if re.fullmatch(r"exit(?: configuration-mode| discard)|quit configuration-mode", text, re.I):
            return "mode-exit"
        if re.fullmatch(r"top|up(?: [0-9]+)?", text, re.I):
            return "navigate"
        if re.fullmatch(r"commit(?: |-)(?:check)(?: \(comment: [^()]*\))?", text, re.I):
            return "config-check"
    if vendor == "fortinet" and text.lower() in ("next", "abort"):
        return "mode-exit"
    if vendor == "mikrotik":
        if text.lower() in ("/quit",):
            return "mode-exit"
        if text in ("/", "..", "/.."):
            return "navigate"
    if re.fullmatch(r"cd(?: [^;\r\n]+)?", text, re.I):
        return "navigate"
    if _PRIVILEGE_MODE.fullmatch(text) or (
        vendor in ("cisco", "bdcom", "vsol", "arista") and re.fullmatch(r"disable(?: [0-9]+)?", text, re.I)
    ):
        return "privilege"
    return ""


def is_change(command, vendor=""):
    """True when a CLI command may change a device. The receiver still retains
    the original command; mode changes are neither config mutations nor views."""
    text = re.sub(r"^do\s+", "", (command or "").strip(), flags=re.I)
    if (vendor or "").lower() == "juniper":
        text = re.sub(r"^run\s+", "", text, flags=re.I)
    return bool(text) and not READ_ONLY.match(text) and not command_mode(text, vendor)


# ---- has the configuration been saved? ------------------------------------------------------------------------
# A change lives only in the running configuration until it is saved; a reload loses it. The Session Log shows
# whether a session's changes were saved, and Backup on configuration change backs a device up sooner once they are.
#   Huawei / H3C        save, save force, save vrpcfg.zip   (VRP 8: commit only applies the change; save stores it);
#                       the answer to "Are you sure to continue?[Y/N]" may come as a record of its own: Y keeps the
#                       save, N cancels it
#   Cisco / BDCOM       write, wr, write memory, write all (BDCOM), copy running-config startup-config (also as IOS
#                       expands it: copy system:/running-config nvram:startup-config); never "write erase".
#                       IOS logs these only through the Device Setup EEM applet
#   Juniper             commit, commit and-quit, commit synchronize; never "commit check", and never
#                       "commit confirmed": Junos rolls it back on its own unless a later commit confirms it
#   MikroTik, FortiGate save every change on their own (FortiGate's default cfg-save automatic)
AUTOSAVE_VENDORS = ("mikrotik", "fortinet")
_SAVE = {
    "huawei": re.compile(r"^save\b(?!\s+logfile\b)", re.I),
    "comware": re.compile(r"^save\b(?!\s+logfile\b)", re.I),
    "cisco": re.compile(r"^(?:do\s+)?(?:wr(?:i(?:te?)?)?(?:\s+(?:mem(?:o(?:ry?)?)?|all))?|"
                        r"copy\s+(?:system:/?)?run\S*\s+(?:nvram:/?)?start\S*)\s*$", re.I),
    "arista": re.compile(r"^(?:do\s+)?(?:wr(?:i(?:te?)?)?(?:\s+(?:mem(?:o(?:ry?)?)?|all))?|"
                         r"copy\s+(?:system:/?)?run\S*\s+(?:nvram:/?)?start\S*)\s*$", re.I),
    "juniper": re.compile(r"^commit(?!-check\b)\b(?!.*\b(?:check|confirmed)\b)", re.I),
}
# Change events a device writes as a result of the save itself, not a new change: Cisco "configuration finished"
# (CONFIG_I, sent on leaving configuration mode after "do write"), Junos change-log lines (UI_CFG_AUDIT_*, written
# while the commit runs: "set: [interfaces ...] ..."). Right after a save they leave the device saved.
_SAVE_ECHO = {
    "cisco": re.compile(r"^configuration finished\b", re.I),
    "arista": re.compile(r"^configuration finished\b", re.I),
    "juniper": re.compile(r"^(?:set|delete|insert|rename|activate|deactivate|replace|annotate|protect|unprotect)"
                          r":\s*\[", re.I),
}
# Huawei records the answer to its own confirmation prompts ("[Y/N]:") as a command of its own: never a change
_HW_REPLY = re.compile(r"^(?:y|yes|n|no)$", re.I)


def saves_config(vendor, command, result=""):
    """True when this change event saved the configuration (or the vendor saves every change on its own).
    A save the device reports as failed is not one."""
    vendor = (vendor or "").lower()
    if vendor in AUTOSAVE_VENDORS:
        return True
    if (result or "").strip().lower().startswith("fail"):
        return False
    pattern = _SAVE.get("cisco" if vendor in ("bdcom", "vsol") else vendor)
    return bool(pattern and pattern.match((command or "").strip()))


def _within_seconds(ts, saved, limit=30):
    if ts is None or saved is None:
        return True
    try:
        diff = ts - saved
        secs = diff.total_seconds() if hasattr(diff, "total_seconds") else float(diff)
        return 0 <= secs <= limit
    except TypeError:
        return True


def classify_change(state, ts, vendor, command, result=""):
    """What one change event of a device is, read in the order received: "save" (save / write memory / commit),
    "echo" (a line the save writes itself), "reply" (the answer to a Huawei confirmation prompt),
    "mode" (legacy configuration-mode entry) or "change"
    (a real change). state is the device's own dict, kept between calls: state["saved"] is the time up to which
    an explicit save covers the configuration (absent: no save seen yet). A vendor that saves every change on its
    own gives "change" and sets state["autosave"]."""
    vendor = (vendor or "").lower()
    text = (command or "").strip()
    # Older parsed rows classified an exact mode entry as change. Ignore it
    # for derived save/change state without altering immutable audit history.
    if command_mode(text, vendor):
        return "mode"
    if vendor in AUTOSAVE_VENDORS:
        state["autosave"] = True
        return "change"
    right_after = state.get("now", False)
    if saves_config(vendor, text, result):
        state.update(before=state.get("saved"), saved=ts, now=True)
        return "save"
    if vendor in ("huawei", "comware") and _HW_REPLY.match(text):
        if right_after:
            state["saved"] = ts if text[:1].lower() == "y" else state.get("before")    # N cancels the save
            state["now"] = False
        return "reply"
    echo = _SAVE_ECHO.get("cisco" if vendor in ("bdcom", "vsol") else vendor)
    if right_after and echo and echo.match(text) and _within_seconds(ts, state.get("saved"), 30):
        state["saved"] = ts
        if vendor in ("cisco", "bdcom", "vsol", "arista"):
            state["now"] = False
        return "echo"
    state["now"] = False
    return "change"


def change_state(changes):
    """Change events (ip, time, vendor, command, result), in the order received -> (real, saved, autosave):
    real {ip: [times of its real changes]} (saves, their echo lines and prompt answers left out); saved {ip: time
    up to which an explicit save covers it}; autosave: the addresses whose vendor saves every change on its own."""
    real, states = {}, {}
    for ip, ts, vendor, command, result in changes:
        if classify_change(states.setdefault(ip, {}), ts, vendor, command, result) == "change":
            real.setdefault(ip, []).append(ts)
    saved = {ip: st["saved"] for ip, st in states.items() if st.get("saved") is not None}
    return real, saved, {ip for ip, st in states.items() if st.get("autosave")}


def real_change_users(changes):
    """Change events (ip, time, vendor, command, result, username), in the order received -> {ip: username} of the
    newest real change per device (skipping saves, their echo lines and prompt answers)."""
    last, states = {}, {}
    for ip, ts, vendor, command, result, username in changes:
        if classify_change(states.setdefault(ip, {}), ts, vendor, command, result) == "change":
            last[ip] = username
    return last


def newest_saves(changes):
    """{device ip: time up to which its configuration is saved}: by an explicit save (change_state), or - on a
    vendor that saves every change on its own - by its newest change."""
    real, saved, autosave = change_state(changes)
    for ip in autosave:
        saved[ip] = real[ip][-1]
    return saved


# ---- the device's host name, from the syslog header ----------------------------------------------------------
# <189>Nov 24 2026 11:19:00 Training-Room-AS-04 %%01SHELL/5/CMDRECORD...     (Huawei)
# <189>Nov 24 11:19:00 core-rtr mgd[1234]: UI_CMDLINE_READ_LINE...            (Juniper, RFC 3164)
# <189>1 2026-11-24T11:19:00+06:00 core-rtr mgd 1234 UI_LOGIN_EVENT ...      (RFC 5424)
# ... devname="FGT-01" ...                                                     (Fortinet)
# Cisco writes its name only with "logging origin-id hostname" (_CISCO_HOST); without it the address is shown.
_TS = (r"(?:[A-Z][a-z]{2}\s+\d{1,2}(?:\s+\d{4})?\s+\d{1,2}:\d{2}:\d{2}(?:\.\d+)?"
       r"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)(?:Z|[+-]\d{2}:?\d{2})?")
_HOST = re.compile(r"^<\d{1,3}>(?:1 )?" + _TS + r"\s+([A-Za-z0-9][A-Za-z0-9._-]{0,63})\s")
_FORTI_HOST = re.compile(r'\bdevname="?([A-Za-z0-9][A-Za-z0-9._-]{0,63})')
# Cisco with "logging origin-id hostname": <189>812: SUST-EDGE-R1: *Nov 24 12:41:13.080 BST: %SYS-5-CONFIG_I: ...
# (the sequence number is optional; the name starts with a letter, so a number is never taken for it)
_CISCO_HOST = re.compile(r"^<\d{1,3}>(?:\d+:\s*)?([A-Za-z][A-Za-z0-9._-]{0,63}):\s+(?:\d+:\s+)?[*.]?[A-Z][a-z]{2}\s+\d")


_TZ_NAMES = frozenset({"UTC", "GMT", "BST", "EST", "EDT", "CST", "CDT", "PST", "PDT", "IST", "CET", "CEST"})


def hostname(data):
    """The host name in a syslog message's header, or "" (none written, or only an address)."""
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else (data or "")
    m = _HOST.match(text) or _CISCO_HOST.match(text) or _FORTI_HOST.search(text)
    if not m:
        return ""
    name = m.group(1)
    if re.fullmatch(r"[\d.]+", name) or name.upper() in _TZ_NAMES:
        return ""
    return name


def _clean(value, limit=MAX_COMMAND):
    value = re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", " ", value or "").strip()
    return value[:limit]


# CLI command records and unparsed syslog samples are single lines. When a sensitive
# keyword appears, suppress the remaining arguments, including quoted/encoded values.
_CREDENTIAL = re.compile(
    r"\b(?:password|passwd|passphrase|secret|community|key|key-string|private-key|preshared-key|"
    r"pre-shared-key|auth-pwd|priv-pwd|token|psk|psksecret|authkey|snmp-server\s+user|"
    r"enable\s+(?:sec|pass)|(?:username|local-user|super)\s+\S+\s+(?:pass|sec)|"
    r"(?:snmp-server|snmp-agent)\s+comm|(?:auth|priv)[-_]?pass)\b"
    r"|://[^/\s:@]+:[^/\s@]+@|-----BEGIN [^-]*PRIVATE KEY", re.I)


def redact_command(value, limit=MAX_COMMAND):
    text = _clean(value, limit)
    sensitive = _CREDENTIAL.search(text)
    if sensitive:
        end = sensitive.start() if sensitive.group().startswith("://") else sensitive.end()
        text = text[:end] + " " + MASK
    return mask_line(text)[:limit]


def _event(vendor, kind, username, command="", source_ip="", result=""):
    username = _clean(username, 64).strip("'\"")
    if not username:
        return None
    cleaned_ip = _clean(source_ip, 64)
    if set(cleaned_ip or "") <= {"*", " "}:           # Huawei writes Ip=** when it hides the address
        cleaned_ip = ""
    elif cleaned_ip:
        try:
            cleaned_ip = str(ipaddress.ip_address(cleaned_ip))
        except ValueError:
            cleaned_ip = ""
    return {"vendor": vendor, "kind": kind, "username": username, "source_ip": cleaned_ip,
            "command": redact_command(command), "result": _clean(result, 32)}


# ---- Huawei VRP 5 / VRP 8 ----------------------------------------------------------------------------------
# SHELL/5/CMDRECORD(s)[3]:Recorded command information. (Task=VT0, Ip=10.0.0.5, VpnName=, User=shamim,
#   AuthenticationMethod="RADIUS", Command="display interface brief", Result=Success)
# SSH/5/SSH_USER_LOGIN(l): The SSH user succeeded in logging in. (UserName=shamim, IPAddress=10.0.0.5, ...)
#   Huawei also writes the start and end of a session as a CMDRECORD whose Command is not a command at all:
#   Command="log on" / "log on success" when a login was accepted, "log on fail" (or "log on" with
#   Result=Fail) when it was refused (wrong password, or RADIUS sent Access-Reject because the user may not log in
#   to this device), and Command="log off" when the user left (quit, or the window was closed). These are logins
#   and logouts, never changes.
_HW_TAG = re.compile(r"(?:%%\d*|\b)([A-Z][A-Z0-9_]+)/\d/([A-Z][A-Z0-9_]+)")
_HW_LOGIN_RECORD = re.compile(r"^log\s*(on|in|off|out)(?:\s+(fail|succe)\w*)?$", re.I)


def login_record(command, result=""):
    """"login" / "login-failed" / "logout" when a Huawei command record is really the start or end of a session
    ("log on", "log on success", "log on fail", "log off"), else None. Without an outcome word in the command,
    the record's Result tells a refused login from an accepted one."""
    m = _HW_LOGIN_RECORD.match((command or "").strip())
    if not m:
        return None
    if m.group(1).lower() in ("off", "out"):
        return "logout"
    outcome = (m.group(2) or result or "").strip().lower()
    return "login-failed" if outcome.startswith("fail") else "login"


_HW_KV = re.compile(r'([A-Za-z][A-Za-z0-9_]*)=("(?:[^"\\]|\\.)*"|[^,)]*)')


def _hw_fields(text):
    m = re.search(r"\((?=\s*[A-Za-z_]+=)", text)        # the "(Key=value, ...)" part
    body = text[m.end():] if m else text
    return {k.lower(): v.strip().strip('"').rstrip(".") for k, v in _HW_KV.findall(body)}


def huawei(text):
    m = _HW_TAG.search(text)
    if not m:
        return None
    module, name = m.group(1), m.group(2)
    f = _hw_fields(text[m.end():])
    user = f.get("user") or f.get("username") or f.get("user_name") or ""
    ip = f.get("ip") or f.get("ipaddress") or f.get("useraddress") or f.get("ipaddr") or ""
    if name == "CMDRECORD":
        command = f.get("command", "")
        result = f.get("result", "")
        login = login_record(command, result)
        if login:
            how = "" if login == "logout" else (f.get("authenticationmethod") or "").lower()
            return _event("huawei", login, user, how, ip, result)
        return _event("huawei", "change" if is_change(command, "huawei") else "command", user, command, ip, result)
    if "LOGIN" in name or "LOGOUT" in name or module in ("SSH", "TELNET") and "USER" in name:
        if any(w in name for w in ("FAIL", "REJECT", "DENY", "LOCK", "LIMIT", "MAX")):
            kind = "login-failed"
        elif any(w in name for w in ("LOGOUT", "OFFLINE", "DISCONNECT", "CLOSE", "TIMEOUT")):
            kind = "logout"
        elif any(w in name for w in ("LOGIN", "ONLINE", "SUCCESS")):
            kind = "login"
        else:
            return None
        how = module.lower() if module in ("SSH", "TELNET", "FTPS", "SFTP", "HTTP") else ""
        return _event("huawei", kind, user, how, ip)
    return None


# ---- Cisco IOS / IOS-XE (also BDCOM, which copies the Cisco messages on many firmwares) ----------------------
# %PARSER-5-CFGLOG_LOGGEDCMD: User:shamim  logged command:interface GigabitEthernet0/1
# %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: shamim] [Source: 10.0.0.5] [localport: 22] at ...
# %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: x] [Source: 10.0.0.5] [localport: 22] [Reason: ...] at ...
# %SYS-5-CONFIG_I: Configured from console by shamim on vty0 (10.0.0.5)
_CISCO_CMD = re.compile(r"%PARSER-\d-CFGLOG_LOGGEDCMD:\s*User:\s*(\S+)\s+logged command:\s*(.*)$", re.I)
_CISCO_LOGIN = re.compile(r"%SEC_LOGIN-\d-(LOGIN_SUCCESS|LOGIN_FAILED|LOGOUT)\b.*?\[user:\s*([^\]]*)\]"
                          r"(?:.*?\[Source:\s*([^\]]*)\])?", re.I)
# Show / exec commands, sent by the EEM applet of Device Setup (Cisco logs configuration commands only):
# %HA_EM-5-LOG: VAULT-CLI-LOG: user=shamim cmd=show running-config
_CISCO_EEM = re.compile(r"%HA_EM-\d-LOG:\s*VAULT-CLI-LOG:\s*user=(\S*)\s+cmd=(.*)$", re.I)
# end / exit / quit already show up from the archive log ("configuration finished", exit), so the applet's copy
# is left out; configure terminal is not logged by the archive, so it is kept
_CISCO_MODE = re.compile(r"^(?:end|exit|quit)$", re.I)
# End of a session, sent by IOS as soon as it closes (quit / exit, or the window or connection just dropped):
# %SSH-5-SSH2_CLOSE: SSH2 Session from 10.0.0.5 (tty = 0) for user 'shamim' using crypto cipher 'aes128-ctr' ... closed
# %SYS-6-LOGOUT: User shamim has exited tty session 2(10.0.0.5)      (level 6: needs "logging trap informational")
# A refused SSH login (wrong password, or RADIUS Access-Reject). IOS writes LOGIN_FAILED only with
# "login on-failure log"; this one comes with "ip ssh logging events", which also sends SSH2_CLOSE for the
# refused connection - so the failure must be known, or that close would look like a logout:
# %SSH-5-SSH2_USERAUTH: User 'x' authentication for SSH2 Session from 10.0.0.5 (tty = 0) using crypto cipher
#   'aes128-ctr', hmac 'hmac-sha1' Failed
_CISCO_SSH_AUTH_FAIL = re.compile(r"%SSH-\d-SSH2_USERAUTH:\s*User\s+'([^']*)'\s+authentication for SSH2 Session"
                                  r"\s+from\s+(\S+).*\bfail", re.I)
_CISCO_SSH_CLOSE = re.compile(r"%SSH-\d-SSH2_CLOSE:\s*SSH2 Session from\s+(\S+).*?for user\s+'([^']*)'", re.I)
_CISCO_EXIT = re.compile(r"%SYS-\d-LOGOUT:\s*User\s+(\S+)\s+has exited tty session\s+\d+(?:\(([^)]*)\))?", re.I)
_CISCO_CONFIG = re.compile(r"%SYS-\d-CONFIG_I:\s*Configured from (\S+) by (\S+)(?:\s+on\s+\S+)?(?:\s*\(([^)]*)\))?",
                           re.I)


def cisco(text):
    m = _CISCO_EEM.search(text)
    if m:
        user, command = m.group(1), m.group(2).strip()
        if not user.startswith("$") and saves_config("cisco", command):
            # write memory / copy run start: an exec command, so the archive never logs it; only the applet does
            return _event("cisco", "change", user, command)
        if user.startswith("$") or is_change(command, "cisco") or _CISCO_MODE.match(command):
            # $_cli_username not known on this IOS; changes are logged by the archive (CFGLOG) message already;
            # end / exit / quit are already in the log from the archive (see _CISCO_MODE)
            return None
        return _event("cisco", "command", user, command)
    m = _CISCO_CMD.search(text)
    if m:
        command = m.group(2)
        return _event("cisco", "change" if is_change(command, "cisco") else "command", m.group(1), command)
    m = _CISCO_LOGIN.search(text)
    if m:
        kind = {"LOGIN_SUCCESS": "login", "LOGIN_FAILED": "login-failed", "LOGOUT": "logout"}[m.group(1).upper()]
        return _event("cisco", kind, m.group(2), "", m.group(3) or "")
    m = _CISCO_SSH_AUTH_FAIL.search(text)
    if m:
        return _event("cisco", "login-failed", m.group(1), "ssh", m.group(2))
    m = _CISCO_SSH_CLOSE.search(text)
    if m and m.group(2):
        return _event("cisco", "logout", m.group(2), "", m.group(1))
    m = _CISCO_EXIT.search(text)
    if m:
        return _event("cisco", "logout", m.group(1), "", m.group(2) or "")
    m = _CISCO_CONFIG.search(text)
    if m:
        return _event("cisco", "change", m.group(2), f"configuration finished (from {m.group(1)})", m.group(3) or "")
    return None


# ---- Juniper Junos ---------------------------------------------------------------------------------------------
# UI_CMDLINE_READ_LINE: User 'shamim', command 'show interfaces terse '
# UI_COMMIT: User 'shamim' requested 'commit' operation (comment: none)
# UI_CFG_AUDIT_SET: User 'shamim' set: [interfaces ge-0/0/0 description] <unconfigured> -> "uplink"
# UI_LOGIN_EVENT: User 'shamim' login, class 'j-super-user' [1234], ssh-connection '10.0.0.5 51234 10.0.0.1 22'
# UI_LOGOUT_EVENT: User 'shamim' logout
# SSHD_LOGIN_FAILED: Login failed for user 'x' from host '10.0.0.5'      (SSH: wrong password / RADIUS reject)
# LOGIN_FAILED: Login failed for user x from host 10.0.0.5               (telnet / console)
_JUN = re.compile(r"\b(UI_[A-Z_]+):\s*User '([^']*)'(.*)$")
_JUN_FAIL = re.compile(r"\b(?:SSHD_)?LOGIN_FAILED:\s*Login failed for user\s+'?([^'\s]+)'?"
                       r"(?:\s+from host\s+'?([0-9A-Fa-f:.]+))?", re.I)


def juniper(text):
    m = _JUN_FAIL.search(text)
    if m:
        return _event("juniper", "login-failed", m.group(1), "", m.group(2) or "")
    m = _JUN.search(text)
    if not m:
        return None
    tag, user, rest = m.groups()
    if tag == "UI_CMDLINE_READ_LINE":
        c = re.search(r"command '(.*)'\s*$", rest)
        command = c.group(1) if c else ""
        return _event("juniper", "change" if is_change(command, "juniper") else "command", user, command)
    if tag in ("UI_COMMIT", "UI_COMMIT_CONFIRMED"):
        c = re.search(r"requested '([^']*)' operation(.*)$", rest)
        default_cmd = "commit confirmed" if tag == "UI_COMMIT_CONFIRMED" else "commit"
        cmd_text = (c.group(1) + c.group(2)).strip() if c else default_cmd
        if tag == "UI_COMMIT_CONFIRMED" and not cmd_text.lower().startswith("commit confirmed"):
            cmd_text = f"commit confirmed {cmd_text}".strip()
        return _event("juniper", "change", user, cmd_text)
    if tag.startswith("UI_CFG_AUDIT"):
        return _event("juniper", "change", user, rest.lstrip(" ,:"))
    if tag == "UI_LOGIN_EVENT":
        c = re.search(r"-connection '([^\s']+)", rest)
        return _event("juniper", "login", user, "", c.group(1) if c else "")
    if tag == "UI_LOGOUT_EVENT":
        return _event("juniper", "logout", user)
    if tag == "UI_AUTH_EVENT" and "fail" in rest.lower():
        return _event("juniper", "login-failed", user)
    return None


# ---- MikroTik RouterOS -----------------------------------------------------------------------------------------
# user shamim logged in from 10.0.0.5 via ssh          user shamim logged out from 10.0.0.5 via ssh
# user shamim logged in via local                      (console: no address)
# login failure for user x from 10.0.0.5 via ssh
# ip address added by ssh:shamim@10.0.0.5 (*5 = /ip address add address=10.1.1.1/24 interface=ether2)
# interface ether1 changed by winbox-3.40/tcp-msg(winbox):shamim@10.0.0.5 (/interface set ether1 disabled=yes)
# RouterOS 7 adds the action number:  address added by winbox-3.41/tcp-msg(winbox):shamim@10.0.0.5/action:12 (...)
# RouterOS 6 without a session:       ip address added by shamim
_MT_LOGIN = re.compile(r"\buser (\S+) logged (in|out)(?: from ([0-9A-Fa-f:.]+))?(?: via ([A-Za-z0-9_-]+))?", re.I)
_MT_FAIL = re.compile(r"\blogin failure for user (\S+) from ([0-9A-Fa-f:.]+)(?: via ([A-Za-z0-9_-]+))?", re.I)
_MT_CHANGE = re.compile(r"^(\S.*?) (added|changed|removed|moved) by (\S+)(?: \((.*)\))?\s*$")
# what comes before the message itself: "Nov 23 10:41:05 MikroTik " and the topics "system,info,account "
_MT_HEAD = re.compile(r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d\s+\S+\s+)?(?:[a-z]+(?:,[a-z]+)+:?\s+)?")
_MT_TOPIC = re.compile(r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d\s+\S+\s+)?[a-z]+(?:,[a-z]+)+:?\s+")
_MT_ACTION = re.compile(r"/action:\d+$")
_MT_NON_USER = {
    "dhcp-client", "dhcp", "script", "scheduler", "system", "netwatch", "ppp", "hotspot",
    "capsman", "ups", "cloud", "auto", "ipsec", "ospf", "bgp", "rip", "ldp", "mpls",
    "vrrp", "bridge", "wireless", "lte",
}


def _mikrotik_actor(by):
    """Extract (username, source_ip, has_session) from RouterOS 'by' token, supporting user@domain."""
    token = _MT_ACTION.sub("", by)
    has_action = token != by
    head, sep, maybe_ip = token.rpartition("@")
    source_ip = ""
    user_part = token
    if sep and maybe_ip:
        try:
            ipaddress.ip_address(maybe_ip)
            source_ip = maybe_ip
            user_part = head
        except ValueError:
            pass
    if ":" in user_part:
        has_session = True
        user = user_part.rsplit(":", 1)[1]
    else:
        has_session = bool(source_ip) or has_action
        user = user_part
    if not user or "/" in user or any(ch.isspace() for ch in user):
        return None
    if not has_session and user.lower() in _MT_NON_USER:
        return None
    return user, source_ip, has_session


def mikrotik(text):
    m = _MT_LOGIN.search(text)
    if m:
        return _event("mikrotik", "login" if m.group(2).lower() == "in" else "logout", m.group(1), m.group(4) or "",
                      m.group(3) or "")
    m = _MT_FAIL.search(text)
    if m:
        return _event("mikrotik", "login-failed", m.group(1), m.group(3) or "", m.group(2))
    has_topic = bool(_MT_TOPIC.match(text))
    m = _MT_CHANGE.search(_MT_HEAD.sub("", text, count=1))
    if m:
        what, verb, by, detail = m.groups()
        if "%" in what or ": " in what:
            return None
        actor = _mikrotik_actor(by)
        if not actor:                                # not done by a person (a script, the scheduler, ...)
            return None
        user, source_ip, has_session = actor
        if not has_topic and not has_session:
            return None
        command = re.sub(r"^\*[0-9A-Fa-f]+\s*=\s*", "", detail or "") or f"{what} {verb}"
        return _event("mikrotik", "change", user, command, source_ip)
    return None


# ---- Fortinet FortiGate / FortiSwitch (key=value event logs) ------------------------------------------------------
# logid="0100044547" type="event" subtype="system" user="shamim" ui="ssh(10.0.0.5)" action="Edit"
#   cfgpath="system.interface" cfgobj="port1" cfgattr="alias[->wan]" msg="Edit system.interface port1"
# FortiSwitch: log_id=0103023811 ... user="admin" ui="GUI(192.168.99.132)" action=edit cfg_path="router.static" cfg_obj="1"
# logid="0100032001" ... user="shamim" ui="ssh(10.0.0.5)" action="login" status="success" msg="Administrator ..."
_FORTI_KV = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')


def fortinet(text):
    # FortiGate writes logid= / cfgpath= / cfgobj= / cfgattr=; FortiSwitch writes log_id= / cfg_path= / cfg_obj= / cfg_attr=
    if ("logid=" not in text and "log_id=" not in text) or "user=" not in text:
        return None
    f = {k.replace("_", ""): v.strip('"') for k, v in _FORTI_KV.findall(text)}
    user, action = f.get("user", ""), f.get("action", "").lower()
    subtype = f.get("subtype", "").lower()
    ui = f.get("ui", "")
    if subtype == "vpn" or action in ("tunnel-up", "tunnel-down", "negotiate"):
        return None
    if subtype and subtype != "system" and not ui and not f.get("cfgpath"):
        return None
    ip_m = re.search(r"\(([^)]*)\)", ui)
    ip = ip_m.group(1) if ip_m else f.get("srcip", "")
    how = ui.split("(")[0]
    if action == "login":
        return _event("fortinet", "login" if f.get("status", "").lower() == "success" else "login-failed", user,
                      how, ip)
    if action == "logout":
        return _event("fortinet", "logout", user, how, ip)
    if f.get("cfgpath"):
        parts = [f.get("action", ""), f.get("cfgpath", ""), f.get("cfgobj", ""), f.get("cfgattr", "")]
        return _event("fortinet", "change", user, " ".join(p for p in parts if p), ip)
    return None


# ---- Arista EOS ------------------------------------------------------------------------------------------------
# Logins (EOS writes them with "aaa authentication policy on-success log" / "on-failure log"):
# Aaa: %AAA-5-LOGIN: Login from 10.0.0.5 on vty3 for user 'shamim' succeeded
# Aaa: %AAA-4-LOGIN_FAILED: Login from 10.0.0.5 on vty3 for user 'x' failed: bad password
# Aaa: %AAA-5-LOGOUT: Logout from 10.0.0.5 on vty3 for user 'shamim'
# Accounting to syslog ("aaa accounting exec default start-stop logging" and
# "aaa accounting commands all default start-stop logging"): user, line, address, start / stop, attributes
# Aaa: %ACCOUNTING-6-EXEC: shamim vty3 10.0.0.5 start task_id=4 start_time=1765272600.0 timezone=UTC service=shell
# Aaa: %ACCOUNTING-6-CMD: shamim vty3 10.0.0.5 stop task_id=7 start_time=1765272610.0 timezone=UTC service=shell
#   priv-lvl=15 cmd=show version
# A command is read from its "stop" record only (start-stop sends both), so it is counted once.
# ConfigAgent: %SYS-5-CONFIG_E: Enter configuration mode from console by shamim on vty3 (10.0.0.5)
# ConfigAgent: %SYS-5-CONFIG_I: Configured from console by shamim on vty3 (10.0.0.5)
_ARISTA_AAA = re.compile(r"%AAA-\d-(LOGIN|LOGIN_FAILED|LOGOUT|LOGIN_FAIL)\b:?(.*)$", re.I)
_ARISTA_AAA_USER = re.compile(r"\buser\s+'([^']*)'|\buser\s+([^\s',:]+)", re.I)
_ARISTA_AAA_FROM = re.compile(r"\bfrom\s+([0-9A-Fa-f:.]+)\b")
_ARISTA_ACCT = re.compile(r"%ACCOUNTING-\d-(EXEC|CMD):\s*(\S+)\s+\S+\s+(\S+)\s+(?:(start|stop)\b)?(.*)$", re.I)
_ARISTA_CONFIG_E = re.compile(r"%SYS-\d-CONFIG_E:\s*Enter configuration mode from (\S+) by (\S+)"
                              r"(?:\s+on\s+\S+)?(?:\s*\(([^)]*)\))?", re.I)


def arista(text):
    m = _ARISTA_AAA.search(text)
    if m:
        tag, rest = m.group(1).upper(), m.group(2)
        u, ip = _ARISTA_AAA_USER.search(rest), _ARISTA_AAA_FROM.search(rest)
        if not u:
            return None
        kind = {"LOGIN": "login", "LOGOUT": "logout"}.get(tag, "login-failed")
        if kind == "login" and re.search(r"\bfail", rest, re.I):
            kind = "login-failed"
        return _event("arista", kind, u.group(1) or u.group(2), "", ip.group(1) if ip else "")
    m = _ARISTA_ACCT.search(text)
    if m:
        tag, user, address, phase, attrs = m.groups()
        phase = (phase or "").lower()
        if tag.upper() == "EXEC":
            if not phase:
                return None
            return _event("arista", "login" if phase == "start" else "logout", user, "", address)
        if phase == "start":                       # the stop record of the same command follows
            return None
        c = re.search(r"\bcmd=(.*)$", attrs)
        command = re.sub(r"\s*<cr>\s*$", "", c.group(1)) if c else ""
        if not command:
            return None
        return _event("arista", "change" if is_change(command, "arista") else "command", user, command, address)
    m = _ARISTA_CONFIG_E.search(text)
    if m:
        return _event("arista", "command", m.group(2), f"configure (from {m.group(1)})", m.group(3) or "")
    m = _CISCO_CONFIG.search(text)
    if m:
        return _event("arista", "change", m.group(2), f"configuration finished (from {m.group(1)})", m.group(3) or "")
    return None


# ---- HPE Comware / H3C -----------------------------------------------------------------------------------------
# <189>Dec  9 15:30:26 2026 core-sw %%10SHELL/6/SHELL_CMD: -Line=vty0-IPAddr=10.0.0.5-User=shamim; Command is
#   display interface brief
# %%10SHELL/5/SHELL_LOGIN: shamim logged in from 10.0.0.5.       (older software: "VTY logged in from ...")
# %%10SHELL/5/SHELL_LOGOUT: shamim logged out from 10.0.0.5.
# %%10SHELL/5/SHELL_LOGINFAIL: shamim failed to log in from 10.0.0.5.
# %%10LOGIN/5/LOGIN_FAILED: shamim failed to log in from 10.0.0.5.
# %%10SSHS/6/SSHS_AUTH_FAIL: SSH user x (IP: 10.0.0.5) didn't pass public key authentication for wrong ...
# %%10SSHS/6/SSHS_LOG: Authentication failed for user x from 10.0.0.5 port 50112 because of invalid username
#   or wrong password.
# Every failure is a refused login (login-failed); SSHS_CONNECT / SSHS_DISCONNECT are left out, so the closing of a
# refused connection is never read as a logout.
_CW_TAG = re.compile(r"(?:%%\d*|\b)(SHELL|LOGIN|SSHS)/\d/([A-Z][A-Z0-9_]+):\s*(.*)$")
# "-Line=vty0-IPAddr=10.0.0.5-User=noc-admin;": User comes last, so a "-" in a user name is kept
_CW_IP = re.compile(r"-IPAddr=([^-;\s]*)")
_CW_USER = re.compile(r"-User=([^;]*);")
_CW_LINE = re.compile(r"^(?:VTY|TTY|AUX|CON|CONSOLE)\d*$", re.I)     # older software names the line, not the user
_CW_WHO = re.compile(r"(?:^|;\s*)(\S+) (logged in|logged out|failed to log in) from ([0-9A-Fa-f:.]+?)\.?(?:\s|$)")
_CW_SSH_FAIL = re.compile(r"(?:SSH user (\S+) \(IP: ([0-9A-Fa-f:.]+)\)|Authentication failed for user (\S+) "
                          r"from ([0-9A-Fa-f:.]+))", re.I)


def comware(text):
    m = _CW_TAG.search(text)
    if not m:
        return None
    module, name, body = m.groups()
    ip_m, user_m = _CW_IP.search(body), _CW_USER.search(body)
    f = {"ipaddr": ip_m.group(1) if ip_m else "", "user": user_m.group(1).strip() if user_m else ""}
    if set(f["user"]) <= {"*"}:                   # User=** : signed in without a user name, so nobody to show
        f["user"] = ""
    if name == "SHELL_CMD":
        c = re.search(r";\s*Command is\s+(.*)$", body)
        command = c.group(1).strip() if c else ""
        if not command:
            return None
        return _event("comware", "change" if is_change(command, "comware") else "command", f.get("user", ""), command,
                      f.get("ipaddr", ""))
    if module == "SSHS":
        if "FAIL" not in name and not re.search(r"\bAuthentication failed\b|didn't pass", body, re.I):
            return None
        w = _CW_SSH_FAIL.search(body)
        if not w:
            return None
        return _event("comware", "login-failed", w.group(1) or w.group(3), "ssh", w.group(2) or w.group(4))
    if name in ("SHELL_LOGIN", "SHELL_LOGOUT", "SHELL_LOGINFAIL", "LOGIN_FAILED", "LOGIN_FAIL"):
        w = _CW_WHO.search(body)
        user = f.get("user") or (w.group(1) if w else "")
        if not user or _CW_LINE.match(user) or set(user) <= {"*"}:
            return None
        ip = f.get("ipaddr") or (w.group(3) if w else "")
        kind = ("login-failed" if "FAIL" in name else "logout" if name == "SHELL_LOGOUT" else "login")
        return _event("comware", kind, user, "", ip)
    return None


# ---- BDCOM Cisco-compatible firmware -------------------------------------------------------------------------
# The repository already supports these Cisco-style messages explicitly. Do not call them
# Cisco events when the configured NAS is BDCOM; keep the same command/save semantics.
def bdcom(text):
    event = cisco(text)
    return {**event, "vendor": "bdcom"} if event else None


def _valid_actor(user):
    return bool(user and user not in ("-", "?", "*", "**"))


# ---- V-SOL OLT / Switch --------------------------------------------------------------------------------------
# Observed V-SOL console log wording: "User Login User <name> logged in from <ip> on vty".
# The corresponding logout/failure variants below are accepted only when the explicit
# category, outcome, actor, address and management transport agree. Exact remote-syslog
# output varies by firmware; ONU subscriber authentication is NOT management authentication.
_VSOL_TAG = re.compile(r"\bUser\s+(?:Login(?:\s+Fail(?:ed|ure)?)?|Logout)\s*:?\s+User\b", re.I)
_VSOL_USER = re.compile(
    r"\bUser\s+(Login(?:\s+Fail(?:ed|ure)?)?|Logout)\s*:?\s+User\s+(\S+)\s+"
    r"(logged in|logged out|failed to log in)\s+from\s+([0-9A-Fa-f:.]+)\s+"
    r"on\s+(vty\d*|tty\d*|console|ssh|telnet|web)\.?$", re.I)


def _vsol_native(text):
    m = _VSOL_USER.search(text)
    if not m:
        return None
    tag, user, action, address, protocol = m.groups()
    kind = {"logged in": "login", "logged out": "logout", "failed to log in": "login-failed"}[action.lower()]
    tag = tag.lower()
    if ((kind == "logout") != (tag == "logout") or
            ("fail" in tag and kind != "login-failed") or not _valid_actor(user)):
        return None
    result = _event("vsol", kind, user, protocol.lower(), address)
    return result if result and result["source_ip"] else None


def vsol(text):
    # Only with a configured hint: Cisco-compatible tags on V-SOL firmware, if sent.
    # A logged CLI command may itself contain words resembling a native login record.
    event = cisco(text)
    return {**event, "vendor": "vsol"} if event else _vsol_native(text)


# ---- TP-Link Omada -------------------------------------------------------------------------------------------
# Omada SDN Controller User Guide, section 8.5.2 (Events), documents the controller
# administrator log message with an IP address; cloud-access wording is in the
# Monitor the Network configuration guide. Do not parse client association/portal
# authentication as a management session. No actor or outcome is inferred from generic logs.
_OMADA_AUTH = re.compile(
    r"\b(?:Cloud\s+)?(?:Main-)?Administrator\s+(\S+)\s+"
    r"(logged in to|logged out of|logged out from|failed to log in to)\s+the controller"
    r"(?:\s+from\s+(Cloud Access|[0-9A-Fa-f:.]+?))?\.?$", re.I)


def omada(text):
    m = _OMADA_AUTH.search(text)
    if not m:
        return None
    user, action, address = m.groups()
    if not _valid_actor(user):
        return None
    kind = ("login-failed" if action.lower().startswith("failed") else
            "logout" if action.lower().startswith("logged out") else "login")
    # Login/failure needs an explicit origin; a controller logout may omit it.
    if not address and kind != "logout":
        return None
    cloud = bool(address and address.lower() == "cloud access")
    event = _event("omada", kind, user, "cloud" if cloud else "", "" if cloud else address or "")
    if not event or (address and not cloud and not event["source_ip"]):
        return None
    return event


# ---- Dell SmartFabric OS10 ------------------------------------------------------------------------------------
# ALM_AUTH_EVENT is documented in the OS10 System Log Message Reference. Its PAM payload
# is observed in Dell Community diagnostic logs. Match the explicit SSH session/failed
# authentication payload: the tag alone does not establish whether a login was successful.
# A bare SSH disconnect, generic system PAM event, or ALM accounting record without a
# user/session outcome cannot be safely promoted to a management session.
_DELL_AUTH = re.compile(
    r"%(?:log[-\w]*:)?ALM_AUTH_EVENT:\s*Authentication event was raised\s+MESSAGE=(.*)$", re.I)
_DELL_SESSION = re.compile(
    r"^pam_unix\(sshd:session\):\s*session\s+(opened|closed)\s+for user\s+([^\s()]+)"
    r"(?:\s+.*|\(uid=\d+\).*)?$", re.I)
_DELL_AUTH_FAIL = re.compile(r"^pam_unix\(sshd:auth\):\s*authentication failure\s*;", re.I)
_DELL_USER = re.compile(r"(?:^|\s)user=([^\s;]+)")
_DELL_RHOST = re.compile(r"(?:^|\s)rhost=([^\s;]+)")


def dell(text):
    m = _DELL_AUTH.search(text)
    if not m:
        return None
    body = m.group(1).strip()
    host = _DELL_RHOST.search(body)
    address = host.group(1) if host else ""
    session = _DELL_SESSION.fullmatch(body)
    if session and _valid_actor(session.group(2)):
        return _event("dell", "login" if session.group(1).lower() == "opened" else "logout",
                      session.group(2), "ssh", address)
    if _DELL_AUTH_FAIL.match(body):
        user = _DELL_USER.search(body)
        if user and _valid_actor(user.group(1)):
            return _event("dell", "login-failed", user.group(1), "ssh", address)
    return None


PARSERS = {"huawei": huawei, "cisco": cisco, "juniper": juniper, "fortinet": fortinet, "mikrotik": mikrotik,
           "arista": arista, "comware": comware, "bdcom": bdcom, "vsol": vsol, "omada": omada, "dell": dell}
# BDCOM/V-SOL Cisco-compatible messages must not be autodetected as BDCOM or V-SOL.
# Distinct native tags are safe to try before broad older patterns (e.g. MikroTik).
_AUTO_PARSERS = (huawei, cisco, juniper, fortinet, mikrotik, arista, comware)
_PARSE_ORDERS = {p: (p, *(other for other in _AUTO_PARSERS if other is not p)) for p in PARSERS.values()}
# NAS Clients vendor -> the parser tried first for messages from that device
HINTS = {"huawei": "huawei", "huawei-3": "huawei", "cisco": "cisco", "bdcom": "bdcom", "juniper": "juniper",
         "fortinet": "fortinet", "mikrotik": "mikrotik", "arista": "arista", "comware": "comware",
         "vsol": "vsol", "v-sol": "vsol", "omada": "omada", "tplink": "omada", "tp-link": "omada",
         "dell": "dell", "dell_os10": "dell"}
_PRI = re.compile(r"^\s*<\d{1,3}>\s*(?:1\s)?")


def parse(message, vendor=""):
    """One syslog message (bytes or str) -> event dict, or None when it is not about a user's action.
    vendor (the NAS Clients type of the sender, optional) picks the parser that is tried first."""
    if isinstance(message, bytes):
        message = message.decode("utf-8", "replace")
    text = _PRI.sub("", message).strip()
    if not text:
        return None
    first = PARSERS.get(HINTS.get((vendor or "").strip().lower(), ""))
    candidates = _PARSE_ORDERS.get(first, _AUTO_PARSERS)
    # Cheap marker checks keep the native auth parsers off the ordinary syslog
    # hot path. On a candidate message, give explicit legacy tagged records
    # priority: a CLI command can contain quoted text that looks like a login.
    # The MikroTik parser is looser, so try it only after the native markers.
    marker = text.lower()
    vsol_tag = ("user" in marker and ("login" in marker or "logout" in marker)
                and _VSOL_TAG.search(text))
    dell_tag = "alm_auth_event:" in marker
    omada_tag = "administrator" in marker and "controller" in marker
    if vsol_tag or dell_tag or omada_tag:
        # A malformed V-SOL native record must remain unparsed, not become a
        # misleading MikroTik login/logout through its generic "user ..." regex.
        legacy = tuple(p for p in candidates if p not in (mikrotik, vsol, dell, omada))
        native = ((_vsol_native,) if vsol_tag else ()) + ((dell,) if dell_tag else ()) + (
            (omada,) if omada_tag else ())
        candidates = (*legacy, *native) if vsol_tag else (*legacy, *native, mikrotik)
    for parser in candidates:
        try:
            event = parser(text)
        except Exception:          # a strange message must never stop the receiver
            event = None
        if event:
            # Relabel Cisco-compatible records of known NAS vendors without
            # identifying arbitrary Cisco-format senders as those vendors.
            if event["vendor"] == "cisco" and first in (bdcom, vsol):
                event = {**event, "vendor": "bdcom" if first is bdcom else "vsol"}
            return event
    return None
