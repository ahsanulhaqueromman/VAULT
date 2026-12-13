"""Config Compliance Audit — pure read-only baseline checks over saved device configurations.

Pure Python (standard library only). Any displayed config snippet comes strictly from `masked_text`
or static safe descriptions so non-administrator operators never see credentials or SNMP strings.
"""
import re

RULES = (
    {
        "id": "no-telnet",
        "title": "Telnet disabled on management lines",
        "severity": "critical",
        "recommendation": "Disable Telnet and enforce SSH-only access on VTY/management interfaces.",
    },
    {
        "id": "no-weak-snmp",
        "title": "No default SNMP community ('public' / 'private')",
        "severity": "critical",
        "recommendation": "Remove default 'public'/'private' communities and switch to SNMPv3 authPriv.",
    },
    {
        "id": "aaa-radius",
        "title": "AAA / RADIUS authentication configured",
        "severity": "warning",
        "recommendation": "Configure centralized RADIUS authentication via Access Control -> Device Setup.",
    },
    {
        "id": "syslog-enabled",
        "title": "Remote syslog forwarding configured",
        "severity": "warning",
        "recommendation": "Forward device syslog to VAULT for Session Log and hardware alarm visibility.",
    },
    {
        "id": "ntp-enabled",
        "title": "NTP time synchronization configured",
        "severity": "warning",
        "recommendation": "Configure NTP servers so timestamps in backups, logs, and certificates stay accurate.",
    },
    {
        "id": "ssh-v2",
        "title": "SSH management / v2 enabled",
        "severity": "warning",
        "recommendation": "Enable SSH v2 (and disable legacy SSHv1 fallback where supported).",
    },
)

_TELNET_BAD = re.compile(
    r"(?im)^\s*(?:"
    r"transport\s+input\s+(?:.*\btelnet\b|\ball\b)"
    r"|protocol\s+inbound\s+(?:telnet|all)\b"
    r"|telnet\s+server\s+enable\b"
    r"|set\s+system\s+services\s+telnet\b"
    r"|/ip\s+service\s+set\s+telnet\b[^\n]*disabled=no"
    r")"
)
_WEAK_SNMP_RAW = re.compile(
    r"(?im)(?:"
    r"^\s*snmp-server\s+community\s+(?:public|private)(?:\s|$)"
    r"|^\s*snmp-agent\s+community\s+(?:read|write)\s+(?:simple|cipher)?\s*(?:public|private)(?:\s|$)"
    r"|^\s*set\s+snmp\s+community\s+(?:public|private)(?:\s|$)"
    r"|/snmp\s+community\s+add[^\n]*\bname=(?:\"?(?:public|private)\"?)(?:\s|$)"
    r")"
)
_AAA_OK = re.compile(
    r"(?im)(?:"
    r"^\s*aaa\s+new-model\b"
    r"|^\s*radius[- ]server\b"
    r"|^\s*radius-scheme\b"
    r"|^\s*set\s+system\s+radius-server\b"
    r"|/radius\s+add\b"
    r"|^\s*config\s+user\s+radius\b"
    r")"
)
_SYSLOG_OK = re.compile(
    r"(?im)(?:"
    r"^\s*logging\s+(?:host|trap|\d+\.\d+\.\d+\.\d+)\b"
    r"|^\s*info-center\s+loghost\b"
    r"|^\s*set\s+system\s+syslog\s+host\b"
    r"|/system\s+logging\s+action\b"
    r"|^\s*config\s+log\s+syslogd"
    r")"
)
_NTP_OK = re.compile(
    r"(?im)(?:"
    r"^\s*ntp\s+server\b"
    r"|^\s*ntp-service\s+(?:unicast-server|server)\b"
    r"|^\s*sntp(?:-client|\s+unicast|\s+server)\b"
    r"|^\s*set\s+system\s+ntp\b"
    r"|/system\s+ntp\b"
    r"|^\s*config\s+system\s+ntp\b"
    r")"
)
_SSH_OK = re.compile(
    r"(?im)(?:"
    r"^\s*ip\s+ssh\s+version\s+2\b"
    r"|^\s*stelnet\s+server\s+enable\b"
    r"|^\s*ssh\s+server\s+(?:enable|compatibility)\b"
    r"|^\s*set\s+system\s+services\s+ssh\b"
    r"|^\s*transport\s+input\s+ssh\b"
    r"|^\s*protocol\s+inbound\s+ssh\b"
    r"|/ip\s+service\s+set\s+ssh\b"
    r")"
)


def _snippet_from_match(masked_text, raw_match_span):
    """Extract the matching line(s) from masked_text around the match offset safely."""
    if not masked_text:
        return ""
    lines = masked_text.splitlines()
    # Find the matching line by line index if line counts match, else return first line mentioning keywords.
    start_pos = raw_match_span[0]
    return lines[min(len(lines) - 1, start_pos)] if lines else ""


def _masked_line_for(masked_text, pattern):
    m = pattern.search(masked_text or "")
    if m:
        return m.group(0).strip()
    return ""


def _evaluate_rule(rule, raw_text, masked_text):
    rid = rule["id"]
    if rid == "no-telnet":
        m = _TELNET_BAD.search(raw_text or "")
        if m:
            snippet = _masked_line_for(masked_text, _TELNET_BAD) or "Telnet enabled in line configuration"
            return False, "Telnet access permitted", snippet
        return True, "Telnet not enabled", ""

    if rid == "no-weak-snmp":
        if _WEAK_SNMP_RAW.search(raw_text or ""):
            # Never echo raw SNMP community strings in compliance output.
            return False, "Default SNMP community ('public' or 'private') detected", "Default SNMP community detected (value hidden)"
        return True, "No default SNMP community found", ""

    if rid == "aaa-radius":
        m = _AAA_OK.search(raw_text or "")
        if m:
            return True, "AAA / RADIUS configured", _masked_line_for(masked_text, _AAA_OK)
        return False, "No RADIUS / AAA configuration detected", "Missing aaa new-model / radius-server / radius-scheme"

    if rid == "syslog-enabled":
        m = _SYSLOG_OK.search(raw_text or "")
        if m:
            return True, "Remote syslog host configured", _masked_line_for(masked_text, _SYSLOG_OK)
        return False, "No remote syslog destination found", "Missing logging host / info-center loghost"

    if rid == "ntp-enabled":
        m = _NTP_OK.search(raw_text or "")
        if m:
            return True, "NTP server configured", _masked_line_for(masked_text, _NTP_OK)
        return False, "No NTP server configured", "Missing ntp server / ntp-service"

    if rid == "ssh-v2":
        m = _SSH_OK.search(raw_text or "")
        if m:
            return True, "SSH management / v2 detected", _masked_line_for(masked_text, _SSH_OK)
        return False, "Explicit SSH v2 / stelnet setting not detected", "Missing ip ssh version 2 / stelnet server enable"

    return True, "Checked", ""


def audit_config(device_meta, raw_text, masked_text):
    """Run all compliance checks against one device's latest configuration."""
    findings = []
    for rule in RULES:
        passed, summary, snippet = _evaluate_rule(rule, raw_text, masked_text)
        findings.append({
            "rule_id": rule["id"],
            "title": rule["title"],
            "severity": "pass" if passed else rule["severity"],
            "passed": passed,
            "device_id": device_meta.get("id"),
            "device_name": device_meta.get("name") or device_meta.get("ip") or "",
            "device_ip": device_meta.get("ip") or "",
            "device_type": device_meta.get("device_type") or "",
            "file": device_meta.get("file") or "",
            "summary": summary,
            "snippet": snippet,
            "recommendation": rule["recommendation"],
        })
    return findings


def summarize_compliance(device_audits, devices_without_backup=0):
    """Aggregate per-device findings into overall score, rule breakdown, and sorted findings."""
    all_findings = []
    for rows in (device_audits or []):
        all_findings.extend(rows)

    total = len(all_findings)
    passed = sum(1 for f in all_findings if f["passed"])
    critical = sum(1 for f in all_findings if f["severity"] == "critical")
    warning = sum(1 for f in all_findings if f["severity"] == "warning")
    score_pct = round(passed * 100.0 / total, 1) if total else None

    order = {"critical": 0, "warning": 1, "pass": 2}
    sorted_findings = sorted(
        all_findings,
        key=lambda f: (order.get(f["severity"], 3), (f["device_name"] or "").lower(), f["rule_id"]),
    )
    rule_summary = []
    for rule in RULES:
        r_rows = [f for f in all_findings if f["rule_id"] == rule["id"]]
        rule_summary.append({
            "id": rule["id"],
            "title": rule["title"],
            "severity": rule["severity"],
            "passed": sum(1 for f in r_rows if f["passed"]),
            "failed": sum(1 for f in r_rows if not f["passed"]),
        })

    return {
        "score_pct": score_pct,
        "total_checks": total,
        "passed": passed,
        "critical": critical,
        "warning": warning,
        "devices_checked": len(device_audits or []),
        "devices_without_backup": int(devices_without_backup or 0),
        "rules": rule_summary,
        "findings": sorted_findings,
    }
