"""Syslog over TCP (RFC 6587): cut the byte stream of one connection into messages. Pure Python.

Two framings exist and devices choose one:
  * octet counting:  "<length> <message>"  (the message may contain line breaks), e.g. b"23 <13>Oct 1 ..."
  * line based:      messages end with LF (or NUL; CR before it is dropped)
A stream that starts with a digit is octet-counted, anything else is line based (a syslog message itself
starts with "<").
"""
MAX_MESSAGE = 8192                      # longer messages are cut, like the UDP receiver's datagram limit
MAX_FRAME = 4 * MAX_MESSAGE             # bytes one connection may hold back while a message arrives


class FramingError(ValueError):
    """The stream cannot be syslog: the connection is closed."""


def split_frames(buffer):
    """(messages, rest of the buffer still waiting for more bytes). Raises FramingError on garbage."""
    frames = []
    while buffer:
        if buffer[:1].isdigit():
            space = buffer.find(b" ", 0, 11)
            if space < 0:
                if len(buffer) > 10:
                    raise FramingError("message length is not a number")
                break                                   # the length is still arriving
            digits = buffer[:space]
            if not digits.isdigit():
                raise FramingError("message length is not a number")
            length = int(digits)
            if length == 0 or length > MAX_FRAME:
                raise FramingError("message length out of range")
            end = space + 1 + length
            if len(buffer) < end:
                break
            frames.append(buffer[space + 1:end][:MAX_MESSAGE])
            buffer = buffer[end:]
        else:
            cut = min((i for i in (buffer.find(b"\n"), buffer.find(b"\x00")) if i >= 0), default=-1)
            if cut < 0:
                if len(buffer) > MAX_FRAME:
                    raise FramingError("line too long")
                break
            line = buffer[:cut].rstrip(b"\r")
            if line:
                frames.append(line[:MAX_MESSAGE])
            buffer = buffer[cut + 1:]
    return frames, buffer
