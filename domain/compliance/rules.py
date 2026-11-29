"""Compliance rules: validation, evaluation, drift. Pure Python."""
import difflib
import re

from domain.compliance.entities import ABSENT, KINDS, PRESENT, SEVERITIES, Drift, Finding, Rule
from domain.shared.errors import ValidationError

PATTERN_MAX = 300
NAME_MAX = 120
EVIDENCE_MAX = 200
DRIFT_LINES_MAX = 500
# Nested quantifiers such as (a+)+ or (\s*)* can take exponential time on a long configuration.
_NESTED = re.compile(r"\((?:[^()\\]|\\.)*[+*}]\)\s*[+*{]")

# One click on "Add recommended rules" creates these (administrators can edit or delete them afterwards).
RECOMMENDED = (
    ("SSH only on VTY lines (no Telnet)", r"^\s*transport input .*\btelnet\b", ABSENT, "critical",
     ("cisco_ios", "cisco_nxos", "bdcom", "vsol", "arista_eos")),
    ("Passwords stored encrypted", r"^service password-encryption", PRESENT, "warning", ("cisco_ios", "bdcom", "vsol")),
    ("HTTP management server disabled", r"^ip http server\s*$", ABSENT, "warning", ("cisco_ios",)),
    ("No default SNMP community", r"(?i)\bcommunity\s+(?:read\s+|write\s+)?(?:public|private)\b", ABSENT, "critical", ()),
    ("NTP server configured", r"(?i)^\s*(?:set system )?ntp(?:-service)?\s+(?:server|unicast-server|peer)\b"
     r"|^/system ntp client|^\s*set\s+ntpsync\s+enable", PRESENT, "warning", ()),
    ("Remote syslog configured", r"(?i)^\s*(?:logging\s+(?:host\s+|server\s+)?\d|info-center loghost|set system syslog host"
     r"|/system logging action)", PRESENT, "info", ()),
    ("Telnet server disabled (Huawei)", r"(?i)^\s*telnet server enable", ABSENT, "critical", ("huawei", "hp_comware")),
)


def validate_rule(payload, rule_id=None):
    """Rule from a form payload, or ValidationError."""
    name = str(payload.get("name") or "").strip()
    pattern = str(payload.get("pattern") or "")
    kind = str(payload.get("kind") or PRESENT)
    severity = str(payload.get("severity") or "warning")
    types = payload.get("device_types") or ()
    if isinstance(types, str):
        types = [t for t in re.split(r"[,\s]+", types) if t]
    if not name or len(name) > NAME_MAX:
        raise ValidationError(f"Give the rule a name (at most {NAME_MAX} characters)")
    if not pattern.strip() or len(pattern) > PATTERN_MAX:
        raise ValidationError(f"Enter a pattern (at most {PATTERN_MAX} characters)")
    if _NESTED.search(pattern):
        raise ValidationError("Nested repetition such as (a+)+ is not allowed: it can make the check very slow")
    try:
        re.compile(pattern, re.MULTILINE)
    except re.error as exc:
        raise ValidationError(f"The pattern is not a valid regular expression: {exc}")
    if kind not in KINDS:
        raise ValidationError("Kind must be 'present' (must contain) or 'absent' (must not contain)")
    if severity not in SEVERITIES:
        raise ValidationError("Severity must be critical, warning or info")
    if not isinstance(types, (list, tuple)) or not all(isinstance(t, str) and re.fullmatch(r"[a-z0-9_]{1,40}", t)
                                                       for t in types):
        raise ValidationError("Device types must be device type keys such as cisco_ios")
    return Rule(rule_id, name, pattern, kind, severity, tuple(sorted(set(types))),
                str(payload.get("description") or "").strip()[:500], bool(payload.get("enabled", True)))


def recommended_rules():
    return [Rule(None, n, p, k, s, t) for n, p, k, s, t in RECOMMENDED]


def evaluate(rules, device_type, text):
    """[Finding] of every enabled rule that applies to this device type."""
    findings = []
    for rule in rules:
        if not rule.applies_to(device_type):
            continue
        match = re.search(rule.pattern, text, re.MULTILINE)
        if rule.kind == PRESENT:
            findings.append(Finding(rule.id, rule.name, rule.severity, rule.kind, bool(match)))
        else:
            evidence = ""
            if match:
                start = text.rfind("\n", 0, match.start()) + 1
                end = text.find("\n", match.end())
                evidence = text[start:end if end >= 0 else len(text)].strip()[:EVIDENCE_MAX]
            findings.append(Finding(rule.id, rule.name, rule.severity, rule.kind, not match, evidence))
    return findings


def drift(baseline_name, baseline_text, current_name, current_text):
    """Drift between two (already normalised) configurations. Order-only changes count as no drift."""
    old = [line.rstrip() for line in baseline_text.splitlines() if line.strip()]
    new = [line.rstrip() for line in current_text.splitlines() if line.strip()]
    added, removed = [], []
    for line in difflib.unified_diff(old, new, lineterm="", n=0):
        if line.startswith(("+++", "---", "@@")):
            continue
        (added if line[:1] == "+" else removed).append(line[1:])
    common = set(added) & set(removed)                 # a line that only moved is not a change
    added = [line for line in added if line not in common]
    removed = [line for line in removed if line not in common]
    return Drift(baseline_name, current_name, tuple(added[:DRIFT_LINES_MAX]), tuple(removed[:DRIFT_LINES_MAX]))
