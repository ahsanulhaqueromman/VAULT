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
SAFE_PIPE_FILTERS = {"display", "include", "exclude", "begin", "section", "grep", "egrep", "except", "match",
                     "find", "count", "no-more", "nomore", "more", "last", "trim", "compare", "resolve"}
UNSAFE_COMMAND = re.compile(            # second line of defence behind SAFE_START
    r"(?i)(?:^|[\s|])(?:configure|system-view|reload|reboot|erase|delete|shutdown|poweroff|tftp|ftp|scp|sftp|"
    r"ssh|telnet|ping|traceroute|undo|redirect|tee|show-sensitive)\b")


def command_problem(cmd):
    """Why `cmd` may not be sent to a device, or '' when it is a safe read-only command."""
    if not cmd.strip():
        return "No backup command set for this device type"
    if re.search(r"[\n\r;&`$<>]", cmd):
        return "must be ONE command: no ; & ` $ < > or line breaks"
    if not SAFE_START.search(cmd):
        return "must start with a read-only verb such as show, display, get or export"
    parts = [p.strip() for p in cmd.split("|")]
    for extra in parts[1:]:
        if not extra or extra.split()[0].lower() not in SAFE_PIPE_FILTERS:
            return "may only be piped into display filters (include, exclude, begin, section, display ...)"
    for segment in parts:
        if UNSAFE_COMMAND.search(segment):
            return "contains a command word that can change or disrupt the device"
    return ""
