"""Compliance rules: lines every saved configuration must have, or must not have. Pure rules, no I/O.

A rule checks the newest saved configuration of each device:
  must      - at least one line matches `text`        e.g. "^service password-encryption"
  must_not  - no line matches `text`                  e.g. "^ip http server"
`applies_if` (optional) limits a rule to configurations that have a line matching it, so one rule can target one
platform without a vendor list: "^hostname" (Cisco IOS / NX-OS / Arista), "^sysname" (Huawei VRP).

Text is matched like Config search (domain/backups/config_search.py): words on one line in any order, ignoring
case, "quotes" for an exact phrase. A leading ^ means the line must START with the first word or phrase (spaces
in front are ignored), so "^ip http server" does not match "no ip http server".
"""
from domain.backups import config_search
from domain.shared.errors import ValidationError

KINDS = {"must": "Must have", "must_not": "Must not have"}
NAME_MAX = 80
EVIDENCE_LINES = 5          # matching lines kept per failing device (must_not)
MAX_FAILING = 200           # failing devices listed per rule; the count covers all

# Starting points an administrator can add with one click; each one is an ordinary rule afterwards.
EXAMPLES = [
    {"name": "Cisco: passwords stored encrypted", "kind": "must", "text": "^service password-encryption",
     "applies_if": "^hostname"},
    {"name": "Cisco: web server (HTTP) off", "kind": "must_not", "text": "^ip http server", "applies_if": "^hostname"},
    {"name": "Cisco: no Telnet on VTY lines", "kind": "must_not", "text": "^\"transport input\" telnet",
     "applies_if": "^line vty"},
    {"name": "Cisco: VTY lines not open to every protocol", "kind": "must_not", "text": "^\"transport input all\"",
     "applies_if": "^line vty"},
    {"name": "Cisco: syslog server set", "kind": "must", "text": "^logging host", "applies_if": "^hostname"},
    {"name": "Cisco: NTP server set", "kind": "must", "text": "^ntp server", "applies_if": "^hostname"},
    {"name": "Huawei: Telnet server off", "kind": "must_not", "text": "^telnet server enable",
     "applies_if": "^sysname"},
    {"name": "Huawei: syslog server set", "kind": "must", "text": "^info-center loghost", "applies_if": "^sysname"},
    {"name": "Huawei: NTP server set", "kind": "must", "text": "^ntp-service unicast-server",
     "applies_if": "^sysname"},
    {"name": "No SNMP community \"public\"", "kind": "must_not", "text": "\"community public\"", "applies_if": ""},
    {"name": "No SNMP community \"private\"", "kind": "must_not", "text": "\"community private\"", "applies_if": ""},
]


def pattern(text, field="text"):
    """{"start": bool, "pieces": [...]} of a rule's text; ValidationError (naming `field`) when it is unusable."""
    raw = " ".join(str(text or "").split())
    start = raw.startswith("^")
    try:
        pieces = config_search.terms(raw[1:] if start else raw)
    except ValidationError as exc:
        raise ValidationError(exc.message, field=field)
    return {"start": start, "pieces": pieces}


def line_matches(line, pat):
    low = line.lower()
    if pat["start"] and not low.lstrip().startswith(pat["pieces"][0]):
        return False
    return all(p in low for p in pat["pieces"])


def clean_rule(payload):
    """A rule from a form -> {name, kind, text, applies_if, enabled}; ValidationError names the bad field."""
    payload = payload if isinstance(payload, dict) else {}
    name = " ".join(str(payload.get("name") or "").split())
    if not name:
        raise ValidationError("Give the rule a name", field="name")
    if len(name) > NAME_MAX:
        raise ValidationError(f"Name can be at most {NAME_MAX} characters", field="name")
    kind = payload.get("kind")
    if kind not in KINDS:
        raise ValidationError("Choose Must have or Must not have", field="kind")
    text = " ".join(str(payload.get("text") or "").split())
    pattern(text, "text")
    applies_if = " ".join(str(payload.get("applies_if") or "").split())
    if applies_if:
        pattern(applies_if, "applies_if")
    return {"name": name, "kind": kind, "text": text, "applies_if": applies_if,
            "enabled": payload.get("enabled", True) is not False}


def compile_rule(rule):
    """The rule with its patterns ready for check(); None when its text no longer parses."""
    try:
        return {**rule, "pat": pattern(rule["text"]),
                "when": pattern(rule["applies_if"]) if rule.get("applies_if") else None}
    except ValidationError:
        return None


def check(compiled, lines):
    """One rule on one configuration (a list of lines): None when it does not apply, else (passed, evidence)
    where evidence is [(line number from 1, line)] of the lines that broke a must_not rule."""
    if compiled["when"] and not any(line_matches(l, compiled["when"]) for l in lines):
        return None
    if compiled["kind"] == "must":
        return any(line_matches(l, compiled["pat"]) for l in lines), []
    bad = [(n, l.rstrip()[:config_search.LINE_CHARS]) for n, l in enumerate(lines, 1)
           if line_matches(l, compiled["pat"])]
    return not bad, bad[:EVIDENCE_LINES]


def same_rule(a, b):
    return (a["kind"], a["text"].lower(), (a.get("applies_if") or "").lower()) == \
           (b["kind"], b["text"].lower(), (b.get("applies_if") or "").lower())
