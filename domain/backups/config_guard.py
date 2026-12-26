"""Is a configuration read from a device safe to save as the newest version? Pure rule, no I/O.

A reply can look like a configuration and still be incomplete: a login without full privilege shows only part of
`show running-config`, a wrong view or context shows almost nothing, a session can end early. Saved as the newest
version it would hide the good one. So a configuration much smaller than the last saved one is refused; the
only exception is an explicit, audited administrator approval for a single device and run.
"""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class ReductionApproval:
    job_id: str
    username: str
    device_id: int
    address: str


def content_problem(data):
    """Structural failures cannot be waived, even for a planned reduction."""
    if b"\x00" in data:
        return "invalid", "Unexpected binary data in configuration"
    if not data.strip():
        return "empty", "Empty configuration"
    if re.search(rb"(?i)(--\s*more\s*--|press any key to continue|---- more ----)\s*$", data.rstrip()[-512:]):
        return "incomplete", "The file ends at a paging prompt"
    return None


SHRINK_MIN_CHARS = 2000      # a smaller previous configuration is not compared: small configurations vary a lot


def _lines(text):
    return sum(1 for line in text.splitlines() if line.strip())


def shrink_problem(previous, new, percent):
    """'' when `new` may be saved, else why not. Both are normalized texts; `percent` (0 = off) is the smallest
    size, in percent of `previous`, that is accepted without a person."""
    if percent <= 0 or len(previous) < SHRINK_MIN_CHARS or len(new) * 100 >= len(previous) * percent:
        return ""
    share = round(len(new) * 100 / len(previous))
    return (f"The configuration read from the device is much smaller than the last saved one ({_lines(previous)} "
            f"-> {_lines(new)} lines, {share}% of its size), so it was not saved: the reply may have been cut off, "
            "or the login may lack the privilege to see the whole configuration.")
