"""Change alert: a backup that found a changed configuration opens a "change to review" (bell + Dashboard) until
someone has looked at the diff. Pure rules, no I/O.

The line counts are taken from MASKED configurations (secret_masking.mask), the same text operators see, so a
change of a password alone counts as "hidden values changed" (0 / 0) and the counts reveal nothing more.
"""
import difflib

from domain.backups import secret_masking


def line_counts(old_text, new_text):
    """(added, removed) lines between two configurations, compared masked."""
    old = secret_masking.mask(old_text).splitlines()
    new = secret_masking.mask(new_text).splitlines()
    added = removed = 0
    for line in difflib.unified_diff(old, new, lineterm="", n=0):
        if line.startswith(("---", "+++", "@@")):
            continue
        if line.startswith("+"):
            added += 1
        elif line.startswith("-"):
            removed += 1
    return added, removed


def what(added, removed):
    """"+3 / -1 lines", or a plain sentence when only hidden values (passwords, keys) changed."""
    return f"+{added} / -{removed} lines" if added or removed else "only hidden values (password, key)"


def notice(count, devices):
    """The top-bar notification card for the changes not reviewed yet (None when there are none).
    devices: device names (or addresses) of the newest ones."""
    if not count:
        return None
    names = list(dict.fromkeys(devices))
    shown = ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
    return {"key": "config-changes", "severity": "warning", "icon": "change", "page": "dashboard", "count": count,
            "title": f"{count} configuration change{'s' if count != 1 else ''} to review", "detail": shown}
