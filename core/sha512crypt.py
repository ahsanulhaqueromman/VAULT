"""SHA-512-crypt ("$6$..."), the Crypt-Password FreeRADIUS checks PAP logins against.

A salted hash with 5000 rounds of SHA-512 (Ulrich Drepper's "Unix crypt using SHA-256 and SHA-512", the same
format as /etc/shadow). FreeRADIUS hands it to the system crypt(3), which knows "$6$" on every Linux.
Python 3.13 removed the `crypt` module, so the algorithm is written out here in pure Python.
"""
import hashlib
import secrets

ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
ROUNDS_DEFAULT = 5000
ROUNDS_MIN, ROUNDS_MAX = 1000, 999_999_999
SALT_MAX = 16

# Order in which the 64 digest bytes are written out (glibc sha512-crypt.c).
_ORDER = [((i, i + 21, i + 42), (i + 21, i + 42, i), (i + 42, i, i + 21))[i % 3] for i in range(21)]


def _repeat(digest, length):
    return (digest * (length // len(digest) + 1))[:length]


def _b64(b2, b1, b0, n):
    w = (b2 << 16) | (b1 << 8) | b0
    out = []
    for _ in range(n):
        out.append(ALPHABET[w & 0x3F])
        w >>= 6
    return "".join(out)


def _digest(password, salt, rounds):
    p, s = password, salt
    b = hashlib.sha512(p + s + p).digest()
    a = hashlib.sha512(p + s)
    a.update(_repeat(b, len(p)))
    n = len(p)
    while n:
        a.update(b if n & 1 else p)
        n >>= 1
    a = a.digest()
    p_str = _repeat(hashlib.sha512(p * len(p)).digest(), len(p))
    s_str = _repeat(hashlib.sha512(s * (16 + a[0])).digest(), len(s))
    c = a
    for i in range(rounds):
        h = hashlib.sha512(p_str if i & 1 else c)
        if i % 3:
            h.update(s_str)
        if i % 7:
            h.update(p_str)
        h.update(c if i & 1 else p_str)
        c = h.digest()
    return "".join(_b64(c[x], c[y], c[z], 4) for x, y, z in _ORDER) + _b64(0, 0, c[63], 2)


def sha512_crypt(password, salt=None, rounds=ROUNDS_DEFAULT):
    """'$6$<salt>$<hash>' for `password` (text). A random 16-character salt when none is given; the
    'rounds=' part is written only when it differs from the default 5000, as glibc does."""
    if not isinstance(password, str):
        raise TypeError("password must be text")
    if salt is None:
        salt = "".join(secrets.choice(ALPHABET) for _ in range(SALT_MAX))
    salt = salt[:SALT_MAX]
    if "$" in salt or ":" in salt or "\n" in salt:
        raise ValueError("salt may not contain $, : or a line break")
    rounds = max(ROUNDS_MIN, min(int(rounds), ROUNDS_MAX))
    head = "$6$" if rounds == ROUNDS_DEFAULT else f"$6$rounds={rounds}$"
    return f"{head}{salt}${_digest(password.encode('utf-8'), salt.encode('utf-8'), rounds)}"


def verify(password, hashed):
    """True when `password` gives `hashed` ('$6$[rounds=N$]salt$hash')."""
    if not isinstance(hashed, str) or not hashed.startswith("$6$"):
        return False
    parts = hashed[3:].split("$")
    rounds = ROUNDS_DEFAULT
    if parts and parts[0].startswith("rounds="):
        try:
            rounds = int(parts.pop(0)[7:])
        except ValueError:
            return False
    if len(parts) != 2 or not isinstance(password, str):
        return False
    salt, expected = parts[0][:SALT_MAX], parts[1]
    rounds = max(ROUNDS_MIN, min(rounds, ROUNDS_MAX))
    return secrets.compare_digest(_digest(password.encode("utf-8"), salt.encode("utf-8"), rounds), expected)
