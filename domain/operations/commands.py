"""Bulk show-command runner: which commands and how many devices a run may have. Pure rule."""
import re

from domain.devices.command_policy import command_problem
from domain.shared.errors import ValidationError

MAX_COMMANDS = 10
MAX_DEVICES = 500
MAX_COMMAND_LENGTH = 200
OUTPUT_MAX = 200_000            # characters kept per command and device


def parse_commands(text):
    """One read-only command per line (blank lines and lines starting with # are ignored)."""
    lines = [line.strip() for line in str(text or "").splitlines()]
    commands = [line for line in lines if line and not line.startswith("#")]
    if not commands:
        raise ValidationError("Enter at least one show / display command")
    if len(commands) > MAX_COMMANDS:
        raise ValidationError(f"At most {MAX_COMMANDS} commands per run")
    for cmd in commands:
        if len(cmd) > MAX_COMMAND_LENGTH:
            raise ValidationError(f"'{cmd[:40]}...' is longer than {MAX_COMMAND_LENGTH} characters")
        if problem := command_problem(cmd):
            raise ValidationError(f"'{cmd}' is not allowed: {problem}")
    return commands


def check_targets(ids):
    """Device ids as ints, de-duplicated, within the limit."""
    try:
        clean = list(dict.fromkeys(int(i) for i in ids or ()))
    except (TypeError, ValueError):
        raise ValidationError("Device ids must be numbers")
    if not clean:
        raise ValidationError("Select at least one device")
    if len(clean) > MAX_DEVICES:
        raise ValidationError(f"At most {MAX_DEVICES} devices per run")
    return clean


def clip(text):
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text or "").replace("\r", "")
    return text if len(text) <= OUTPUT_MAX else text[:OUTPUT_MAX] + f"\n... (output cut at {OUTPUT_MAX} characters)"
