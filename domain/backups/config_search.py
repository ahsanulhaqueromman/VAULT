"""Config search: find a piece of text in the saved configurations. Pure rules, no I/O.

The search is plain text, not a regular expression (a pattern typed on a web page must not be able to keep the
server busy), and ignores case. Several words separated by spaces must all be on the same line, in any order,
so "ip route 10.20" finds "ip route 10.20.0.0 255.255.0.0 ..." and "snmp community" finds every
"snmp-server community ..." line. Text in double quotes is one piece: "ntp server" must appear as typed.
"""
import re

from domain.shared.errors import ValidationError

MIN_LEN = 2                # shorter text matches almost every line
MAX_LEN = 200
LINES_PER_DEVICE = 20      # matching lines shown per device; the count still covers every match
MAX_DEVICES = 300          # devices listed; the total still counts every device that matched
LINE_CHARS = 300           # a shown line is cut to this length

_PIECE = re.compile(r'"([^"]+)"|(\S+)')


def terms(query):
    """The pieces of a search, lower case, without repeats -> list. ValidationError when it is too short or
    too long."""
    text = " ".join(str(query or "").split())
    if len(text.replace('"', "")) < MIN_LEN:
        raise ValidationError(f"Type at least {MIN_LEN} characters")
    if len(text) > MAX_LEN:
        raise ValidationError(f"Search text is too long (at most {MAX_LEN} characters)")
    out = []
    for quoted, word in _PIECE.findall(text):
        piece = " ".join((quoted or word).split()).lower()
        if piece and piece not in out:
            out.append(piece)
    if not out or sum(len(p) for p in out) < MIN_LEN:
        raise ValidationError(f"Type at least {MIN_LEN} characters")
    return out


def matches(line, pieces):
    low = line.lower()
    return all(p in low for p in pieces)


def find_lines(text, pieces, keep=LINES_PER_DEVICE):
    """(number of matching lines, [(line number from 1, line)] of the first `keep`) in one configuration."""
    count, shown = 0, []
    for number, line in enumerate(text.splitlines(), 1):
        if matches(line, pieces):
            count += 1
            if len(shown) < keep:
                line = line.rstrip()
                shown.append((number, line if len(line) <= LINE_CHARS else line[:LINE_CHARS] + "…"))
    return count, shown
