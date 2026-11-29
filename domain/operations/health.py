"""Device health: CPU load and power supplies, read with show / display commands. Pure rules.

For every device type: the commands that report CPU load and power-supply state (several candidates where
platforms differ; the first output that parses wins) and tolerant parsers for the common output formats of
Cisco IOS / NX-OS / ASA, Arista, Huawei VRP, HPE Comware, Juniper, MikroTik, FortiOS, BDCOM and V-SOL.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

CISCO_LIKE = {"cpu": ["show processes cpu | include CPU utilization", "show cpu"],
              "power": ["show environment power", "show environment"]}
COMMANDS = {
    "cisco_ios": CISCO_LIKE,
    "bdcom": {"cpu": ["show cpu", "show processes cpu | include CPU"], "power": ["show environment"]},
    "vsol": {"cpu": ["show cpu", "show processes cpu | include CPU"], "power": ["show environment"]},
    "omada": {"cpu": ["show cpu-utilization"], "power": ["show power"]},
    "cisco_nxos": {"cpu": ["show system resources"], "power": ["show environment power"]},
    "cisco_asa": {"cpu": ["show cpu usage"], "power": ["show environment"]},
    "arista_eos": {"cpu": ["show processes top once"], "power": ["show environment power"]},
    "huawei": {"cpu": ["display cpu-usage"], "power": ["display power"]},
    "huawei_smartax": {"cpu": ["display cpu 0/0"], "power": ["display power"]},
    "hp_comware": {"cpu": ["display cpu-usage"], "power": ["display power"]},
    "juniper_junos": {"cpu": ["show chassis routing-engine"], "power": ["show chassis environment pem"]},
    "mikrotik_routeros": {"cpu": ["/system resource print"], "power": ["/system health print"]},
    "fortinet": {"cpu": ["get system performance status"], "power": []},
}

_NUM = r"(\d{1,3}(?:\.\d+)?)"
_BUSY = [re.compile(p, re.IGNORECASE) for p in (
    r"one minute:\s*" + _NUM + "%",                          # Cisco IOS
    r"1 minute:\s*" + _NUM + "%",                            # Cisco ASA
    _NUM + r"%\s+in last 1 minute",                          # HPE Comware
    r"cpu-load:\s*" + _NUM + "%",                            # MikroTik
    r"CPU\s+Usage\s*:?\s*" + _NUM + "%",                     # Huawei VRP
    r"CPU\s+utilization\s+in\s+(?:one|1)\s+minute\s*:?\s*" + _NUM + "%",   # BDCOM / V-SOL
)]
_IDLE = [re.compile(p, re.IGNORECASE) for p in (
    _NUM + r"%?\s*idle\b",                                   # NX-OS "94.50% idle", FortiOS "99% idle"
    r"\bIdle\s+" + _NUM + r"\s+percent",                     # Juniper routing engine
    _NUM + r"\s*id\b",                                       # Linux top (Arista) "95.6 id"
)]
_ANY = re.compile(r"(?i)\bcpu\b[^\n%]{0,60}?" + _NUM + "%")

_OTHER_SENSOR = re.compile(r"(?i)\b(?:fans?|temp\w*|thermal|sensors?|inlet|outlet|hotspot|voltage|cpu|memory)\b"
                           r"|\b(?:fan|temperature)\d*-")
_SLOT = re.compile(r"^\s*(\d{1,2}[A-Za-z]?)\s")
_NAME = re.compile(r"(?i)\b((?:power[\s-]*supply|psu|pwr|pem|ps)\s*[-/#]?\s*\d+(?:/\d+)*)")
_ABSENT = re.compile(r"(?i)\b(?:absent|not\s+present|notpresent|empty|missing|not\s+installed|unpowered)\b")
_FAIL = re.compile(r"(?i)\b(?:fail(?:ed|ure|ing)?|faulty|bad|abnormal|notsupply|not\s+supply|no\s+input|"
                   r"input\s+lost|error|critical|alarm|shutdown|off)\b")
_OK = re.compile(r"(?i)\b(?:ok|good|normal|supply|powered|on)\b")
_HEADER = re.compile(r"(?i)^\s*(?:power\s*id|ps|slot|id|no\.?|psu)?\s*(?:model|type|status|state)\b.*"
                     r"\b(?:status|state|mode|watts|capacity)\b")


@dataclass
class HealthReading:
    device_id: int
    checked_at: datetime
    cpu: Optional[float] = None                 # percent busy (1-minute average where the device reports one)
    psus: list = field(default_factory=list)    # [{"name": "PS1", "state": "ok" | "failed" | "absent"}]
    status: str = "unknown"                     # ok | warning | critical | unknown | unreachable
    error: str = ""


def commands_for(device_type):
    """{"cpu": [...], "power": [...]} for this device type (empty lists for an unknown platform)."""
    return COMMANDS.get(device_type, {"cpu": [], "power": []})


def parse_cpu(text):
    """Percent of CPU in use, or None when the output holds no CPU figure."""
    if not text:
        return None
    for pattern in _BUSY:
        if m := pattern.search(text):
            return _pct(float(m.group(1)))
    for pattern in _IDLE:
        if m := pattern.search(text):
            return _pct(100.0 - float(m.group(1)))
    if m := _ANY.search(text):
        return _pct(float(m.group(1)))
    return None


def _pct(value):
    return round(min(max(value, 0.0), 100.0), 1)


def parse_power(text):
    """[{"name", "state"}] of every power-supply row of a power command's output ('ok', 'failed' or 'absent').
    Rows about fans, temperature and other sensors (some platforms print them together) are skipped."""
    out, seen = [], set()
    for line in (text or "").splitlines():
        if (not line.strip() or set(line.strip()) <= set("-=+ ") or _OTHER_SENSOR.search(line)
                or _HEADER.search(line)):
            continue
        if _ABSENT.search(line):
            state = "absent"
        elif _FAIL.search(line):
            state = "failed"
        elif _OK.search(line):
            state = "ok"
        else:
            continue
        m = _NAME.search(line)
        slot = _SLOT.match(line)
        name = (re.sub(r"\s+", " ", m.group(1)).strip() if m else
                f"PSU {slot.group(1)}" if slot else f"PSU {len(out) + 1}")
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        out.append({"name": name, "state": state})
    return out


def assess(cpu, psus, warn=75, critical=90):
    """Overall state: critical (failed power supply or CPU >= critical), warning, ok, or unknown."""
    if any(p["state"] == "failed" for p in psus) or (cpu is not None and cpu >= critical):
        return "critical"
    if cpu is not None and cpu >= warn:
        return "warning"
    if cpu is None and not psus:
        return "unknown"
    return "ok"


def all_commands(device_type):
    """Every health command of this device type, in order, without repeats (sent in one SSH session)."""
    cmds = commands_for(device_type)
    return list(dict.fromkeys([*cmds["cpu"], *cmds["power"]]))


def reading(device_id, checked_at, device_type, outputs, warn=75, critical=90):
    """HealthReading from {command: output} of all_commands(device_type): the first output that parses wins."""
    cmds = commands_for(device_type)
    cpu = next((v for v in (parse_cpu(outputs.get(c)) for c in cmds["cpu"]) if v is not None), None)
    psus = next((p for p in (parse_power(outputs.get(c)) for c in cmds["power"]) if p), [])
    return HealthReading(device_id, checked_at, cpu, psus, assess(cpu, psus, warn, critical))
