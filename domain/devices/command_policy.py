"""Which commands VAULT may send to a device (pure rule, no I/O)."""
import re

# ---- Which commands may be sent to a device ------------------------------------------------------
# A backup must only READ the configuration. The old guard was a deny-list ("block reload, block
# configure ...") which misses things like `copy running-config tftp://...`, `clear ...`, `ping`,
# `request system reboot` or MikroTik `/system reboot`. We now use an ALLOW-list: the command must
# start with a read-only verb, contain no command chaining, and may only pipe into display filters.
SAFE_START = re.compile(
    r"(?i)^\s*(?:show|display|get|export|/export|/[a-z0-9 /-]+\s+(?:print|export)|uci\s+export|"
    r"list|dir|ls|print)\b")
# No "trim": it cuts the first N characters off every line, so a secret would be saved without the keyword
# ("encrypted-password", "secret" ...) that secret masking needs to recognise it.
SAFE_PIPE_FILTERS = {"display", "include", "exclude", "begin", "section", "grep", "egrep", "except", "match",
                     "find", "count", "no-more", "nomore", "more", "last", "compare", "resolve"}
# Juniper "| display ..." options that keep the text format; xml / json would put the secrets in a shape
# secret masking does not read ("encrypted-password": "...").
SAFE_DISPLAY = {"set", "inheritance", "omit", "detail", "changed", "unhide", "relative"}
UNSAFE_COMMAND = re.compile(            # second line of defence behind SAFE_START
    r"(?i)(?:^|[\s|])(?:configure|system-view|reload|reboot|erase|delete|shutdown|poweroff|tftp|ftp|scp|sftp|"
    r"ssh|telnet|ping|traceroute|undo|redirect|tee|show-s(?:e(?:n(?:s(?:i(?:t(?:i(?:v(?:e)?)?)?)?)?)?)?)?|"
    r"-(?:exec|execdir|ok|okdir|delete|fls|fprint\w*))\b")
# MikroTik: "/<menu path> print|export". SAFE_START accepted any words in the menu path, so an action verb could
# sit in front of the read-only one ("/user remove admin print", "/system reset-configuration print"). The words
# before print / export must be menu names, never one of RouterOS's actions.
MIKROTIK_PATH = re.compile(r"(?i)^\s*/([a-z0-9 /-]*?)\s*(?:print|export)\b")
MIKROTIK_ACTIONS = {"add", "remove", "set", "unset", "edit", "enable", "disable", "reset", "reset-configuration",
                    "reset-counters", "reset-counters-all", "run", "import", "move", "comment", "upgrade", "install",
                    "downgrade", "uninstall", "release", "renew", "flush", "make-static", "clear", "send", "fetch",
                    "generate-key", "check-for-updates", "remove-all", "cancel", "save", "load", "backup",
                    "reboot", "shutdown", "format", "execute"}
# "export file=name" / "print file=name" (or MikroTik abbreviated f= / fi= / fil=) write a file to device storage: not a read
WRITES_FILE = re.compile(r"(?i)(?:^|\s)(?:to-)?file\s*=")
_MIKROTIK_ABBREV_FILE = re.compile(r"(?i)(?:^|\s)(?:to-)?f(?:i(?:l(?:e)?)?)?\s*=")
_PEM_FILTER_WORDS = re.compile(r"(?i)(?:\b(?:begin|end|private|key|rsa|ec|dsa|openssh|snmp|community)\b|---)")
_MIKROTIK_SHOW_SENSITIVE = re.compile(
    r"(?i)(?:^|\s)sh(?:o(?:w(?:-s(?:e(?:n(?:s(?:i(?:t(?:i(?:v(?:e)?)?)?)?)?)?)?)?)?)?)?(?:\s|$)"
)


def command_problem(cmd):
    """Why `cmd` may not be sent to a device, or '' when it is a safe read-only command."""
    if not cmd.strip():
        return "No backup command set for this device type"
    # Printable ASCII only. A device CLI is a line editor: Ctrl-U (\x15) erases what was typed before it,
    # Ctrl-W a word, Tab completes, Ctrl-Z / ESC / C1 codes have their own meaning. "show\x15clear bgp
    # neighbor all" passed every check below, and the device ran only the part after Ctrl-U.
    if any(not " " <= ch <= "~" for ch in cmd):
        return "may contain only printable ASCII characters (no tabs or control characters)"
    if re.search(r"[;&`$<>\[\]]", cmd):
        return "must be ONE command: no ; & ` $ < > [ ] or line breaks"
    if not SAFE_START.search(cmd):
        return "must start with a read-only verb such as show, display, get or export"
    path = MIKROTIK_PATH.match(cmd)
    if path and any(w in MIKROTIK_ACTIONS for w in re.split(r"[\s/]+", path.group(1).lower())):
        return "may only name a menu before print / export, not an action such as add, set or remove"
    if WRITES_FILE.search(cmd) or (
        (cmd.lstrip().startswith("/") or re.search(r"(?i)\b(?:export|print)\b", cmd))
        and _MIKROTIK_ABBREV_FILE.search(cmd)
    ):
        return "may not write a file on the device (file=)"
    if (cmd.lstrip().startswith("/") or re.search(r"(?i)^\s*export\b", cmd)) and _MIKROTIK_SHOW_SENSITIVE.search(cmd):
        return "contains a command word that can change or disrupt the device"
    parts = [p.strip() for p in cmd.split("|")]
    for extra in parts[1:]:
        words = extra.lower().split()
        if not words or words[0] not in SAFE_PIPE_FILTERS:
            return "may only be piped into display filters (include, exclude, begin, section, display ...)"
        if words[0] == "display" and any(w not in SAFE_DISPLAY for w in words[1:]):
            return "may only use text display options (display set, display inheritance ...), not xml or json"
        if words[0] == "find" and any(w.startswith("-") for w in words[1:]):
            return "may not pass options to find"
        rest_text = " ".join(words[1:])
        if words[0] in ("exclude", "except") and _PEM_FILTER_WORDS.search(rest_text):
            return "may not filter out PEM key markers"
        if words[0] in ("grep", "egrep") and any(w.startswith("/") or ".." in w for w in words[1:]):
            return "may not pass file paths to grep"
        if words[0] in ("grep", "egrep") and any(
            re.fullmatch(r"-[a-z]*v[a-z]*", w) or w == "--invert-match" for w in words[1:]
        ) and _PEM_FILTER_WORDS.search(rest_text):
            return "may not filter out PEM key markers"
    for segment in parts:
        if UNSAFE_COMMAND.search(segment):
            return "contains a command word that can change or disrupt the device"
    return ""
