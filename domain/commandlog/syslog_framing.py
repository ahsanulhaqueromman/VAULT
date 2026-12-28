"""Syslog over TCP (RFC 6587): cut the byte stream of one connection into messages. Pure Python.

Two framings exist and devices choose one:
  * octet counting:  "<length> <message>"  (the message may contain line breaks), e.g. b"23 <13>Oct 1 ..."
  * line based:      messages end with LF (or NUL; CR before it is dropped)
A stream that starts with a digit is octet-counted unless it begins with a recognized digit-prefixed
line-based syslog header (ISO-8601 timestamp or Cisco sequence number), in which case it is framed by line.
"""
import re

MAX_MESSAGE = 8192                      # longer messages are cut, like the UDP receiver's datagram limit
MAX_FRAME = 4 * MAX_MESSAGE             # bytes one connection may hold back while a message arrives
_ISO_LINE_RE = re.compile(rb"\d{4}-\d{2}-\d{2}(?:[T ]|\Z)")
_SEQ_LINE_RE = re.compile(rb"\d{1,10}:(?:\S|\s|\Z)")


def is_digit_line_prefix(data, pos=0):
    """True when bytes at `pos` start with an ISO-8601 date or Cisco sequence header rather than an octet length."""
    return bool(_ISO_LINE_RE.match(data, pos) or _SEQ_LINE_RE.match(data, pos))


class FramingError(ValueError):
    """The stream cannot be syslog: the connection is closed."""


def split_frames(buffer):
    """(messages, rest of the buffer still waiting for more bytes). Raises FramingError on garbage."""
    frames = []
    pos, n = 0, len(buffer)
    next_nl = next_nul = -2
    while pos < n:
        if 48 <= buffer[pos] <= 57 and not is_digit_line_prefix(buffer, pos):
            space = buffer.find(b" ", pos, min(n, pos + 11))
            if space < 0:
                if n - pos > 10:
                    raise FramingError("message length is not a number")
                break                                   # the length is still arriving
            digits = buffer[pos:space]
            if not digits.isdigit():
                raise FramingError("message length is not a number")
            length = int(digits)
            if length == 0 or length > MAX_FRAME:
                raise FramingError("message length out of range")
            end = space + 1 + length
            if n < end:
                break
            frames.append(buffer[space + 1:min(end, space + 1 + MAX_MESSAGE)])
            pos = end
        else:
            if next_nl == -2 or (0 <= next_nl < pos):
                next_nl = buffer.find(b"\n", pos)
            if next_nul == -2 or (0 <= next_nul < pos):
                next_nul = buffer.find(b"\x00", pos)
            if next_nl >= 0 and next_nul >= 0:
                cut = next_nl if next_nl < next_nul else next_nul
            else:
                cut = next_nl if next_nl >= 0 else next_nul
            if cut < 0:
                if n - pos > MAX_FRAME:
                    raise FramingError("line too long")
                break
            line = buffer[pos:cut].rstrip(b"\r")
            if line:
                frames.append(line[:MAX_MESSAGE])
            pos = cut + 1
    return frames, buffer[pos:]
