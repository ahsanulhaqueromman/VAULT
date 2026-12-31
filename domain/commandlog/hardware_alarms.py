"""Hardware alarms in a device's own syslog: a power supply, fan or temperature fault, or the CPU over the
threshold set on the device. Pure text work (no database).

The device checks its own hardware and logs a message when something goes wrong and again when it is fine;
VAULT only recognises those messages, so nothing is polled and no reading is guessed. One message ->

    {"kind": "power", "part": "P0", "state": "raise", "text": "%IOSXE_PEM-3-PEMFAIL: The PEM in slot P0 ..."}

kind is one of KINDS, state "raise" (a fault) or "clear" (fine again), part the power supply / fan / slot the
message names ("" when it names none). A message that is not a hardware alarm returns None.

Every vendor words these differently, so the message is read by its words, not by a fixed list of names:
what it is about (power supply, fan, temperature, CPU) and whether it says a fault or a recovery. Examples:

    Cisco    %IOSXE_PEM-3-PEMFAIL: The PEM in slot P0 is switched off or encountering a failure condition.
             %IOSXE_PEM-6-PEMOK: The PEM in slot P0 is functioning properly
             %C6KPWR-SP-4-PSFAIL: power supply 1 output failed.
             %SYS-1-CPURISINGTHRESHOLD: Threshold: Total CPU Utilization(Total/Intr): 91%/2%
             %SYS-1-CPUFALLINGTHRESHOLD: Threshold: Total CPU Utilization(Total/Intr) 40%/1%
    Huawei   DEVM/1/hwPowerRemove_active(l): The power module was removed. (EntPhysicalName="PWR1", ...)
             DEVM/1/hwPowerRemove_clear(l): The power module was inserted. (EntPhysicalName="PWR1", ...)
             SYSTEM/2/hwCPUUtilizationRisingAlarm_active(l): The CPU usage exceeded the pre-set overload threshold.
    Juniper  CHASSISD_FRU_OFFLINE_NOTICE: Taking PEM 0 offline: Removal
"""
import re

KINDS = ("power", "fan", "temperature", "optical", "cpu")
LABELS = {"power": "Power supply", "fan": "Fan", "temperature": "Temperature", "optical": "Optical power", "cpu": "CPU"}
TITLES = {"power": "Power supply fault", "fan": "Fan fault", "temperature": "Temperature alarm",
          "optical": "Optical power alert", "cpu": "High CPU"}
SEVERITY = {"power": "critical", "fan": "critical", "temperature": "critical", "optical": "warning", "cpu": "warning"}
from domain.commandlog.syslog_parsers import redact_command

MAX_TEXT = 300
MAX_SCAN = 1024
# Alarms that ring in the browser (a popup and a sound on every open screen) until someone silences them. CPU
# goes up and down with the load, so it only shows in the bell and on the Dashboard.
RINGS = ("power", "fan", "temperature")

# Messages about a person's command or login are the Session Log's (syslog_parsers.py), never an alarm, even
# when the command says "power" or "fan" (display fan, show environment power ...).
_USER_ACTION = re.compile(r"CMDRECORD|CFGLOG|VAULT-CLI-LOG|UI_CMDLINE|UI_CFG_AUDIT|UI_COMMIT|logged command|"
                          r"\bcmd=|\bcfgpath=|\bcfg_path=|SEC_LOGIN|CONFIG_I\b", re.I)
# Interface link-flap messages can contain TEMP / PWR / FAN in a port description: never treat them as hardware alarms.
_LINK_FLAP = re.compile(
    r"%(?:LINK|LINEPROTO|IFNET|ETHPORT|XCVR|TRANSCEIVER|SFF8472)-|(?:%%\d*|\b)IFNET/\d/LINK_|OPTICAL/|(?:\b|_)DOM(?:\b|_)|\bPHY_\w+_(?:UP|DOWN)\b",
    re.I,
)

# What the message is about, tried in this order (a fan message that mentions the temperature is a fan alarm).
_CPU = re.compile(r"CPU.{0,40}?(?:THRESHOLD|UTILI[SZ]ATION|USAGE|LOAD|OVERLOAD)|"
                  r"(?:THRESHOLD|UTILI[SZ]ATION|USAGE|OVERLOAD).{0,20}?CPU", re.I)
_POWER = re.compile(r"POWER[ _-]?SUPPL|POWER[ _-]?MODULE|\bPSU|\bPEM\b|PEM(?:FAIL|OK)\b|\bPWR|C6KPWR|hwPower|"
                    r"POWER(?:FAIL|REMOVE|INVALID|ABSENT|OFF|LOST)|\bPS\s?\d|_PS_|PSFAIL|PSOK|"
                    r"POWER_(?:FAIL|LOST|SUPPLY|INPUT)", re.I)
_NOT_POWER = re.compile(r"ILPOWER|\bPOE\b|POE_|inline power|POWER_GRANTED|POWER_DENY|POWERED[_ ]DEVICE|"
                        r"power[ -]?(?:on|off) (?:of )?(?:port|interface)|"
                        r"\b(?:certificate|cert|pki|ssl|tls|x\.?509)\b", re.I)
_FAN = re.compile(r"(?:\b|_)FAN(?:S|TRAY|[ _-]TRAY|_?\d+)?(?:\b|_)|hwFan", re.I)
_TEMPERATURE = re.compile(r"TEMPERATURE|(?:\b|_)TEMP(?:\b|_)|THERMAL|OVERHEAT|hwTemp|hwEntityTemp", re.I)
_NOT_TEMP = re.compile(r"\btemp(?:orary)?\s+(?:file|dir|directory|folder|path|buffer)\b", re.I)
_THRESHOLD_PARAM = re.compile(
    r"\b(?:Restore|Recovery|Clear|Normal)Threshold\s*[:=]\s*[^\s,)]+|\brestore\s+threshold\s*[:=]?\s*[^\s,)]+",
    re.I,
)

# Whether it says a fault or a recovery, strongest words first: "not ok" / "not present" are faults even though
# they hold "ok"; "hwPowerFail_clear" is a recovery even though it holds "Fail"; "failed ... temperature normal"
# is a fault, because "fail" outweighs a plain "normal" / "ok".
_NOT_FINE = re.compile(r"\bnot\s+(?:ok|present|operational|working|functioning|detected|powered|providing|"
                       r"available|installed|responding)|"
                       r"\b(?:(?:fail(?:ed|ure)?|unable)\s+to|(?:cannot|can't|could\s+not)(?:\s+to)?)\s+"
                       r"(?:recover|restor\w*|resum\w*|clear|start|set)\b", re.I)
_CLEAR_STRONG = re.compile(r"_clear\b|\bclear(?:ed)?\b|resum|restor|recover|PSOK|PEMOK|"
                           r"functioning properly|FALLING|back to normal|resolved|returned to", re.I)
_RAISE_STRONG = re.compile(r"_active\b|fail|fault|remov|absent|missing|critical|exceed|rising|abnormal|"
                           r"shut ?down|\blost\b|\boffline\b|overheat|overload", re.I)
_CLEAR_WEAK = re.compile(r"\bnormal\b|\bok\b|\bgood\b|\binserted\b", re.I)
_RAISE_WEAK = re.compile(r"\bbad\b|\bhigh\b|\bover\b|alarm|\boff\b|invalid|insufficient|\bdown\b|threshold", re.I)
# "Fan 1 status changed from OK to Failed": only what the status changed TO counts
_CHANGED_TO = re.compile(r"\b(?:(?:status|state)\s+)?(?:changed|went|moved|transition\w*)\s+"
                         r"(?:from\s+\S+(?:\s+\S+){0,3}\s+)?to\s+(.+)$", re.I)

# The part a message names: Huawei's EntPhysicalName / EntityName field first, else "power supply 1", "PEM 0",
# "slot P0", "fan tray 2", "PS1" ...
_HW_PART = re.compile(r'\b(?:EntPhysicalName|EntityName|PhysicalName)\s*=\s*"?([^,")]{1,32})', re.I)
_PART = re.compile(r"\b(?:power[ -]?supply|power[ -]?module|PSU|PEM|PWR|PS|fan(?:[ -]?tray)?|slot|module)"
                   r"\s*(?:[:#]|number|no\.?)?\s*([A-Za-z]?\d{1,3}(?:/\d{1,3}){0,2})\b", re.I)
_PRI = re.compile(r"^\s*<\d{1,3}>\s*(?:1\s)?")


def _clean(text):
    return re.sub(r"[\x00-\x1f\x7f-\x9f  ]", " ", text).strip()


def _kind(text):
    if _CPU.search(text):
        return "cpu"
    if _POWER.search(text) and not _NOT_POWER.search(text):
        return "power"
    if _FAN.search(text):
        return "fan"
    if _TEMPERATURE.search(text) and not _NOT_TEMP.search(text):
        return "temperature"
    return None


def _state(text):
    suffix = re.search(r"[A-Za-z]_(active|clear)\b", text)      # Huawei VRP 8 names say it outright
    if suffix:
        return "raise" if suffix.group(1).lower() == "active" else "clear"
    eval_text = _THRESHOLD_PARAM.sub("", text)
    changed = _CHANGED_TO.search(eval_text)
    if changed:
        target = changed.group(1)
        for words, state in ((_NOT_FINE, "raise"), (_CLEAR_STRONG, "clear"), (_RAISE_STRONG, "raise"),
                             (_CLEAR_WEAK, "clear"), (_RAISE_WEAK, "raise")):
            if words.search(target):
                return state
    for words, state in ((_NOT_FINE, "raise"), (_CLEAR_STRONG, "clear"), (_RAISE_STRONG, "raise"),
                         (_CLEAR_WEAK, "clear"), (_RAISE_WEAK, "raise")):
        if words.search(eval_text):
            return state
    return None


def _part(text, kind):
    if kind == "cpu":
        return ""
    m = _HW_PART.search(text)
    if m:
        return re.sub(r"\s+", " ", m.group(1)).strip()[:32]
    m = _PART.search(text)
    return m.group(1)[:32] if m else ""


# Explicit device-reported optical alarms only. Cisco SFF8472 logs carry per-optic
# thresholds; Huawei ENTITYTRAP OPTICALINVALID fault IDs 136194/136195 indicate low/high
# power but not direction. Never infer an alarm from a cached dBm measurement or a link flap.
_CISCO_OPTICAL = re.compile(
    r"^%SFF8472-\d-THRESHOLD_(VIOLATION|CLEAR|RECOVERY)\s*:\s*"
    r"([A-Za-z][A-Za-z0-9/._-]{0,22})\s*:\s*(RX|TX)\s+power\s+(high|low)\s+(alarm|warning)\b(.*)$",
    re.I,
)
_HUAWEI_OPTICAL = re.compile(r"^(?:%%\d*)?ENTITYTRAP/\d/OPTICALINVALID(?:_(active|clear))?\s*(?:\([^)]*\))?\s*:", re.I)
_OPTICAL_FAULT_ID = re.compile(r"\bEntityTrapFaultID\s*=\s*(136194|136195)\b", re.I)
_OPTICAL_NUMBER = r"([-+]?\d{1,3}(?:\.\d{1,6})?)\s*dBm\b"


def _optical(body):
    match = _CISCO_OPTICAL.match(body)
    if match:
        event, port, axis, level, alarm, tail = match.groups()
        if not any(c.isdigit() for c in port):
            return None
        part = f"{port} {axis.upper()} {level.lower()}"
        # Only explicit, matching recovery messages close an alarm. Missing/stale
        # readings or other ports' messages cannot clear it.
        clear = event.upper() in ("CLEAR", "RECOVERY") or bool(
            re.match(r"\s*(?:cleared|recovered|back to normal)\b", tail, re.I))
        state = "clear" if clear else "raise"
        detail = f"{part} power {alarm.lower()}" + (" cleared" if clear else "")
        for field in ("Operating value", "Threshold value"):
            value = re.search(r"\b" + field + r"\s*:\s*" + _OPTICAL_NUMBER, tail, re.I)
            if value:
                detail += f"; {field}: {value.group(1)} dBm"
        return {"kind": "optical", "part": part, "state": state, "text": detail[:MAX_TEXT]}
    match = _HUAWEI_OPTICAL.match(body)
    fault = _OPTICAL_FAULT_ID.search(body) if match else None
    named = _HW_PART.search(body) if fault else None
    if named:
        port = " ".join(named.group(1).split())
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9/._ -]{0,23}", port):
            return None
        level = "high" if fault.group(1) == "136195" else "low"
        part = f"{port} {level}"
        state = "clear" if (match.group(1) or "").lower() == "clear" else "raise"
        return {"kind": "optical", "part": part, "state": state,
                "text": f"{port}: device-reported {level} optical power" + (" cleared" if state == "clear" else "")}
    return None


def parse(message):
    """One syslog message (bytes or str) -> {"kind", "part", "state", "text"}, or None when it is not a hardware
    alarm (or is about a person's command or login)."""
    if isinstance(message, bytes):
        message = message[: MAX_SCAN * 2].decode("utf-8", "replace")
    elif message and len(message) > MAX_SCAN * 2:
        message = message[: MAX_SCAN * 2]
    text = _clean(_PRI.sub("", message or ""))[:MAX_SCAN]
    if not text:
        return None
    # keep the message from its name on (%FAC-N-NAME / MODULE/n/name / CHASSISD_), without the date and host before it
    start = re.search(r"%[A-Z0-9_]+-|\b[A-Z][A-Z0-9_]+/\d/[A-Za-z]|\bCHASSISD_", text)
    body = text[start.start():] if start else text
    if not body or _USER_ACTION.search(body):
        return None
    optical = None if (start and _USER_ACTION.search(text[:start.start()])) else _optical(body)
    if optical is not None:
        return optical
    if _LINK_FLAP.search(body):
        return None
    kind = _kind(body)
    if kind is None:
        return None
    state = _state(body)
    if state is None:                      # e.g. "Fan speed set to 4200 RPM": information, not an alarm
        return None
    return {"kind": kind, "part": _part(body, kind), "state": state, "text": redact_command(body, MAX_TEXT)}


def label(kind, part):
    """"Power supply P0", "Fan 2", "CPU" - what an alarm is about, for a person."""
    name = LABELS.get(kind, kind)
    return f"{name} {part}" if part else name


def _names(names, keep=5):
    shown = ", ".join(names[:keep])
    return f"{shown} and {len(names) - keep} more" if len(names) > keep else shown


def ringing(alarms):
    """The open alarms that still ring: a RINGS kind nobody has silenced. alarms: rows of hardware_alarms()."""
    return [a for a in alarms if a["kind"] in RINGS and not a.get("silenced")]


def notices(alarms):
    """Top-bar notification cards for the open alarms, one per kind (critical ones first).
    alarms: [{"kind", "part", "device_ip", "name"}] - name is the device's name ("" when unknown)."""
    out = []
    for kind in KINDS:
        rows = [a for a in alarms if a["kind"] == kind]
        if not rows:
            continue
        devices = list(dict.fromkeys(a["name"] or a["device_ip"] for a in rows))
        where = [f"{a['name'] or a['device_ip']} ({a['part']})" if a["part"] else (a["name"] or a["device_ip"])
                 for a in rows]
        out.append({"key": f"hardware-{kind}", "severity": SEVERITY[kind], "icon": "hardware", "count": len(rows),
                    "title": f"{TITLES[kind]} on {len(devices)} device{'s' if len(devices) != 1 else ''}",
                    "detail": _names(list(dict.fromkeys(where))), "page": "dashboard"})
    return out
