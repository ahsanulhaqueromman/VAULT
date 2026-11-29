"""Hide secrets in a device configuration before it is shown to a non-administrator. Pure rule, no I/O.

A saved configuration holds password hashes (many are reversible: Cisco type 7, Huawei/Juniper "cipher"),
SNMP communities, RADIUS / TACACS+ / IKE pre-shared keys and private keys. Operators need the configuration
to work, not those values, so every value below is replaced by MASK. Administrators still get the raw file.

The rules cover Cisco IOS / IOS-XE / NX-OS, Huawei VRP, Juniper (set and hierarchical), FortiOS, MikroTik
and PEM private keys. They err towards hiding: a non-secret word after "key" may be hidden too.
"""
import re

MASK = "<hidden>"

_TYPE = r"(?:(?:\d{1,2}|cipher|simple|ENC|sha256|sha512|md5|ascii|hex|irreversible-cipher|encrypted)\s+)?"
_VALUE = r"(?P<v>\"[^\"]*\"|[^\s;{}]+)"
_PATTERNS = [re.compile(p, re.IGNORECASE) for p in (
    # password / secret family: enable secret 5 X, username u secret 9 X, password cipher X, set passwd ENC X,
    # encrypted-password "X", neighbor n password 7 X, local-user u password irreversible-cipher X ...
    r"\b(?:encrypted-password|secret|password|passwd|passphrase|psksecret|pre-shared-key|shared-key"
    r"|authentication-key|key-string|wpa-psk\s+ascii|ppp\s+chap\s+password)\s+" + _TYPE + _VALUE,
    # MikroTik / key=value styles
    r"\b(?:password|secret|passphrase|wpa2?-pre-shared-key|authentication-key|shared-secret)=" + _VALUE,
    # tacacs-server key 7 X, radius-server key X, server-private a key X, key 7 X inside a server block
    r"(?:^|\s)key\s+(?!chain\b|config-key\b|generate\b|zeroize\b|import\b|export\b|pubkey-chain\b|storage\b)"
    r"(?:[0-9]\s+)?" + _VALUE,
    r"\bcrypto\s+isakmp\s+key\s+(?:\d\s+)?" + _VALUE,
    r"\bmessage-digest-key\s+\d+\s+md5\s+(?:\d\s+)?" + _VALUE,
    # SNMP v1/v2c communities (only on SNMP lines: BGP "set community" is routing policy, not a secret)
    r"\bsnmp-server\s+community\s+" + _VALUE,
    r"\bsnmp-agent\s+community\s+(?:read|write)\s+(?:cipher\s+)?" + _VALUE,
    r"\bsnmp\s+community\s+" + _VALUE,
    # SNMPv3 user auth / priv passwords
    r"\bauth\s+(?:md5|sha\S*)\s+" + _VALUE,
    r"\bpriv\s+(?:des\S*|3des|aes\S*)(?:\s+\d{3})?\s+" + _VALUE,
)]
_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----.*?-----END \1-----", re.DOTALL)


def _hide(match):
    start, end = match.span("v") if match.group("v") is not None else match.span()
    whole = match.group(0)
    offset = match.start()
    return whole[:start - offset] + MASK + whole[end - offset:]


def mask_line(line):
    if MASK in line:
        return line
    for pattern in _PATTERNS:
        line = pattern.sub(_hide, line)
    return line


def mask(text):
    """The configuration with every recognised secret replaced by MASK (line count unchanged)."""
    text = _PEM.sub(lambda m: f"-----BEGIN {m.group(1)}-----\n{MASK}\n-----END {m.group(1)}-----", text)
    return "\n".join(mask_line(line) for line in text.split("\n"))
