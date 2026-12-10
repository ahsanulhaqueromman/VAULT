"""Hide secrets in a device configuration before it is shown to a non-administrator. Pure rule, no I/O.

A saved configuration holds password hashes (many are reversible: Cisco type 7, Huawei/Juniper "cipher",
Juniper $9$), SNMP communities, RADIUS / TACACS+ / IKE pre-shared keys, NTP keys and private keys. Operators
need the configuration to work, not those values, so every value below is replaced by MASK. Administrators
still get the raw file.

The rules cover Cisco IOS / IOS-XE / NX-OS, Huawei VRP, Juniper (set and hierarchical), FortiOS, MikroTik
and PEM private keys. They err towards hiding: a non-secret word after "key" may be hidden too.
"""
import re

MASK = "<hidden>"

# Words that may stand between a keyword and its secret: "password 7 X", "pre-shared-key ascii-text X",
# "pre-shared-key local X", "ntp authentication-key 1 md5 X 7". Up to two of them, so "<num> md5" fits.
_QUALIFIER = (r"(?:\d{1,5}|cipher|simple|ENC|sha\d*|md5|ascii|ascii-text|hex|hexadecimal|irreversible-cipher"
              r"|encrypted|unencrypted|local|remote)")
_TYPE = r"(?:" + _QUALIFIER + r"\s+){0,2}"
_QUOTED = r'"(?:[^"\\]|\\.)*"'
_VALUE = r"(?P<v>" + _QUOTED + r"|[^\s;{}]+)"
# element / key names that hold a secret in XML or JSON configuration output
_SECRET_KEYS = (r"encrypted-password|secret|password|passwd|passphrase|pre-shared-key|shared-key|shared-secret"
                r"|authentication-key|key-string|community|authentication-password|privacy-password|ascii-text"
                r"|hexadecimal|psksecret")
# MikroTik SNMP community entries: the community is the name= of an entry that also has one of these
_MT_SNMP_ATTR = r"\b(?:addresses|read-access|write-access|security|authentication-password|encryption-password)="
_PATTERNS = [re.compile(p, re.IGNORECASE) for p in (
    # password / secret family: enable secret 5 X, username u secret 9 X, password cipher X, set passwd ENC X,
    # encrypted-password "X", neighbor n password 7 X, local-user u password irreversible-cipher X,
    # pre-shared-key ascii-text "$9$X", pre-shared-key local X, ntp authentication-key 1 md5 X 7 ...
    r"\b(?:encrypted-password|secret|password|passwd|passphrase|psksecret|pre-shared-key|shared-key"
    r"|authentication-key|key-string|wpa-psk\s+ascii|ppp\s+chap\s+password)\s+" + _TYPE + _VALUE,
    # MikroTik / key=value styles
    r"\b(?:password|secret|passphrase|wpa2?-pre-shared-key|authentication-key|shared-secret"
    r"|authentication-password|encryption-password)=" + _VALUE,
    # MikroTik: /snmp community add name=X addresses=... (the name IS the community)
    r"^(?=.*" + _MT_SNMP_ATTR + r").*?\bname=" + _VALUE,
    # tacacs-server key 7 X, radius-server key X, server-private a key X, key 7 X inside a server block
    r"(?:^(?:[+\-]\s*)?|\s)key\s+(?!chain\b|config-key\b|generate\b|zeroize\b|import\b|export\b|pubkey-chain\b|storage\b)"
    r"(?:[0-9]\s+)?" + _VALUE,
    r"\bcrypto\s+isakmp\s+key\s+(?:\d\s+)?" + _VALUE,
    r"\bmessage-digest-key\s+\d+\s+md5\s+(?:\d\s+)?" + _VALUE,
    # SNMP v1/v2c communities (only on SNMP lines: BGP "set community" is routing policy, not a secret)
    r"\bsnmp-server\s+community\s+" + _VALUE,
    # Cisco trap / inform target: snmp-server host 10.1.1.1 [vrf V] [informs|traps] [version 1|2c] COMMUNITY
    r"\bsnmp-server\s+host\s+\S+(?:\s+(?:vrf\s+\S+|informs|traps|version\s+(?:1|2c))){0,3}"
    r"\s+(?!version\b|informs\b|traps\b|vrf\b)" + _VALUE,
    r"\bsnmp-agent\s+community\s+(?:read|write)\s+(?:cipher\s+)?" + _VALUE,
    # Huawei trap target: snmp-agent target-host ... params securityname [cipher] COMMUNITY
    r"\bsecurityname\s+(?:cipher\s+)?" + _VALUE,
    r"\bsnmp\s+community\s+(?!add\b|set\b|remove\b|print\b|export\b|\[)" + _VALUE,
    # Juniper hierarchical: snmp { community public { ... } } (also diff-prefixed "+ community public {")
    r"^(?:[+\-]\s*)?\s*community\s+" + _VALUE + r"\s*\{",
    # SNMPv3 user auth / priv passwords
    r"\bauth\s+(?:md5|sha\S*)\s+" + _VALUE,
    r"\bpriv\s+(?:des\S*|3des|aes\S*)(?:\s+\d{3})?\s+" + _VALUE,
    # the same secrets in XML or JSON output (a file saved before "| display xml/json" was refused, or a
    # vendor that writes its configuration that way): <encrypted-password>X</...>, "secret": "X"
    r"<(?:" + _SECRET_KEYS + r")>(?P<v>[^<]+)<",
    r"\"(?:" + _SECRET_KEYS + r")\"\s*:\s*(?P<v>" + _QUOTED + r")",
)]
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_INLINE = re.compile(r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----).+?(-----END [A-Z0-9 ]*PRIVATE KEY-----)")


def _hide(match):
    start, end = match.span("v") if match.group("v") is not None else match.span()
    whole = match.group(0)
    offset = match.start()
    return whole[:start - offset] + MASK + whole[end - offset:]


def mask_line(line):
    """One line with its secrets hidden. A line on its own cannot tell it is inside a private key:
    use mask_lines() for several lines."""
    line = _PEM_INLINE.sub(r"\1" + MASK + r"\2", line)
    for pattern in _PATTERNS:
        line = pattern.sub(_hide, line)
    return line


def mask_lines(lines):
    """Lines with their secrets hidden, the same count. Every line inside a PEM private key is replaced
    (also in a change report, where the lines start with "+ " or "- ")."""
    out, in_key = [], False
    for line in lines:
        if in_key:
            if _PEM_END.search(line):
                in_key = False
                out.append(line)
            else:
                prefix = re.match(r"^[+\- ]?\s*", line).group(0)
                out.append(prefix + MASK)
            continue
        if _PEM_BEGIN.search(line) and not _PEM_END.search(line):
            in_key = True
            out.append(line)
            continue
        out.append(mask_line(line))
    return out


def mask(text):
    """The configuration with every recognised secret replaced by MASK (line count unchanged)."""
    return "\n".join(mask_lines(text.split("\n")))
