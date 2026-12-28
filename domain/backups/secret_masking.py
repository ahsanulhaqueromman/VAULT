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
_QUALIFIER = (r"(?:\d{1,5}|cipher|simple|ENC|sha\d*|md5|hash|hmac-sha\d*-\d+|ascii|ascii-text|hex|hexadecimal"
              r"|irreversible-cipher|encrypted|unencrypted|local|remote)")
_TYPE = r"(?:" + _QUALIFIER + r"\s+){0,3}"
_QUOTED = r'"(?:[^"\\]|\\.)*"'
_VALUE = r"(?P<v>" + _QUOTED + r"|[^\s;{}]+)"
# element / key names that hold a secret in XML or JSON configuration output
_SECRET_KEYS = (r"encrypted-password|secret|password|passwd|passphrase|pre-shared-key|shared-key-cipher|shared-key"
                r"|shared-secret|privacy-key|authentication-key|key-string|community|authentication-password"
                r"|privacy-password|ascii-text|hexadecimal|psksecret")
# MikroTik SNMP community entries: the community is the name= of an entry that also has one of these
_MT_SNMP_ATTR = r"\b(?:addresses|read-access|write-access|security|authentication-password|encryption-password)="
_PATTERNS = [re.compile(p, re.IGNORECASE) for p in (
    # password / secret family: enable secret 5 X, enable password level 15 7 X, super password level 3 cipher X,
    # password hash X, pre-shared-key ascii-text "$9$X", shared-key-cipher X, ntp authentication-key 1 md5 X ...
    r"\b(?:encrypted-password|secret|password|passwd|passphrase|psksecret|pre-shared-key|shared-key-cipher|shared-key"
    r"|privacy-key|authentication-key|key-string|auth-pwd|priv-pwd|md5-key|authkey|wpa-psk\s+ascii|ppp\s+chap\s+password)\s+"
    r"(?:level\s+\d+\s+)?" + _TYPE + _VALUE,
    # MikroTik / key=value styles (including WireGuard private-key / preshared-key)
    r"\b(?:password|secret|passphrase|wpa2?-pre-shared-key|preshared-key|private-key|authentication-key"
    r"|tcp-md5-key|shared-secret|authentication-password|encryption-password)=" + _VALUE,
    # MikroTik: /snmp community add name=X addresses=... (the name IS the community)
    r"^(?=.*" + _MT_SNMP_ATTR + r").*?\bname=" + _VALUE,
    # tacacs-server key 7 X, radius-server key X, server-private a key X, key 7 X inside a server block
    r"(?:^(?:[+\-]\s*)?|\s)key\s+(?!chain\b|config-key\b|generate\b|zeroize\b|import\b|export\b|pubkey-chain\b|storage\b)"
    r"(?:(?:authentication|accounting)\s+)?(?:(?:[0-9]|cipher|simple|ENC|plain)\s+)?" + _VALUE,
    r"\bcrypto\s+isakmp\s+key\s+(?:\d\s+)?" + _VALUE,
    r"\bmessage-digest-key\s+\d+\s+md5\s+(?:\d\s+)?" + _VALUE,
    r"\bauthentication\s+text\s+" + _VALUE,
    # SNMP v1/v2c communities (only on SNMP lines: BGP "set community" is routing policy, not a secret)
    r"\bsnmp-server\s+community\s+" + _VALUE,
    # Cisco ASA trap host: snmp-server host <if> <ip> community <SECRET> [version 2c]
    r"\bsnmp-server\s+host\s+\S+\s+\S+\s+community\s+" + _VALUE,
    # Cisco trap / inform target: snmp-server host 10.1.1.1 [vrf V] [informs|traps] [version 1|2c] [udp-port N] COMMUNITY
    r"\bsnmp-server\s+host\s+\S+(?:\s+(?:vrf\s+\S+|informs|traps|version\s+(?:1|2c)|udp-port\s+\d+)){0,4}"
    r"\s+(?!version\b|informs\b|traps\b|vrf\b|udp-port\b)" + _VALUE,
    r"\bsnmp-agent\s+community\s+(?:read|write)\s+(?:(?:cipher|simple)\s+)?" + _VALUE,
    # Huawei trap target: snmp-agent target-host ... params securityname [cipher|simple] COMMUNITY
    r"\bsecurityname\s+(?:(?:cipher|simple)\s+)?" + _VALUE,
    r"\bsnmp\s+community\s+(?!add\b|set\b|remove\b|print\b|export\b|\[)" + _VALUE,
    # Juniper hierarchical: snmp { community public { ... } } (also diff-prefixed "+ community public {")
    r"^(?:[+\-]\s*)?\s*community\s+" + _VALUE + r"\s*\{",
    # SNMPv3 user auth / priv passwords (Cisco/Juniper & Huawei VRP)
    r"\bauth\s+(?:md5|sha\S*)\s+(?:\d\s+)?" + _VALUE,
    r"\bpriv\s+(?:des\S*|3des|aes\S*)(?:\s+\d{3})?\s+(?:\d\s+)?" + _VALUE,
    r"\bospf\s+authentication-mode\s+(?:md5|hmac-md5|hmac-sha256)\s+\d+\s+(?:(?:cipher|plain|simple)\s+)?" + _VALUE,
    r"\b(?:authentication-mode|privacy-mode)\s+(?:md5|hmac-sha\S*|sha\S*|des\S*|3des|aes\S*)\s+(?:(?:cipher|plain|simple)\s+)?" + _VALUE,
    # the same secrets in XML or JSON output (a file saved before "| display xml/json" was refused, or a
    # vendor that writes its configuration that way): <encrypted-password>X</...>, "secret": "X"
    r"<(?:" + _SECRET_KEYS + r")>(?P<v>[^<]+)<",
    r"\"(?:" + _SECRET_KEYS + r")\"\s*:\s*(?P<v>" + _QUOTED + r")",
)]
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_INLINE = re.compile(r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----).+?(-----END [A-Z0-9 ]*PRIVATE KEY-----)")
_PEM_BODY_LINE = re.compile(r"^([+\- ]?\s*)[A-Za-z0-9+/=]{16,}\s*$")
_FORTI_SNMP_START = re.compile(r"^\s*(?:[+\-]\s*)?config\s+system\s+snmp\s+community\b", re.IGNORECASE)
_FORTI_CONFIG_START = re.compile(r"^\s*(?:[+\-]\s*)?config\b", re.IGNORECASE)
_FORTI_BLOCK_END = re.compile(r"^\s*(?:[+\-]\s*)?end\b", re.IGNORECASE)
_FORTI_SET_NAME = re.compile(r"\bset\s+name\s+" + _VALUE, re.IGNORECASE)
_MT_SECTION = re.compile(r"^[+\- ]*\s*(/.*)$")
_MT_SNMP_NAME = re.compile(r"\bname=" + _VALUE, re.IGNORECASE)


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
    out, in_key, forti_snmp_depth, in_mt_snmp = [], False, 0, False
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
        if _PEM_END.search(line):
            # Missing BEGIN line (truncated diff or "| exclude BEGIN"): mask preceding Base64 body lines.
            for back in range(len(out) - 1, -1, -1):
                body_m = _PEM_BODY_LINE.match(out[back])
                if not body_m:
                    break
                out[back] = body_m.group(1) + MASK
            out.append(mask_line(line))
            continue
        if _FORTI_SNMP_START.search(line):
            forti_snmp_depth = 1
        elif forti_snmp_depth > 0 and _FORTI_CONFIG_START.search(line):
            forti_snmp_depth += 1
        elif forti_snmp_depth > 0 and _FORTI_BLOCK_END.search(line):
            forti_snmp_depth = max(0, forti_snmp_depth - 1)
        sec = _MT_SECTION.match(line)
        if sec:
            in_mt_snmp = sec.group(1).lower().startswith("/snmp community")
        masked = mask_line(line)
        if forti_snmp_depth > 0:
            masked = _FORTI_SET_NAME.sub(_hide, masked)
        if in_mt_snmp:
            masked = _MT_SNMP_NAME.sub(_hide, masked)
        out.append(masked)
    return out


def mask(text):
    """The configuration with every recognised secret replaced by MASK (line count unchanged)."""
    return "\n".join(mask_lines(text.split("\n")))
