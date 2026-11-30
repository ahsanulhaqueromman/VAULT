"""Power supply status read over SNMP: which tables to walk per vendor, and how to read them.

Pure Python (no network, no Django). A walk result is a dict {numeric OID: value}, for example
{"1.3.6.1.4.1.9.9.13.1.5.1.3.1003": 1}. Every vendor keeps power supply state in its own MIB, so each
vendor has an ordered list of SOURCES: the first one that finds at least one power supply wins, and the
standard ENTITY-STATE-MIB is the last try for the rest.

Every source returns the same shape, whatever the vendor:
    [{"name": "PSU 1", "state": "ok"}, {"name": "PSU 2", "state": "fault"}]
state is one of STATES. summarize() turns that list into the numbers shown in the Power column.
"""
import re
from dataclasses import dataclass
from typing import Callable

from domain.shared.errors import ValidationError

STATES = ("ok", "fault", "absent", "unknown")
STATUSES = ("ok", "fault", "unknown", "single")   # per device (summarize)

# ---- standard MIBs -------------------------------------------------------------------------------------------
ENT_DESCR = "1.3.6.1.2.1.47.1.1.1.1.2"       # ENTITY-MIB entPhysicalDescr
ENT_CLASS = "1.3.6.1.2.1.47.1.1.1.1.5"       # entPhysicalClass: 6 = powerSupply
ENT_NAME = "1.3.6.1.2.1.47.1.1.1.1.7"        # entPhysicalName
ENT_STATE_OPER = "1.3.6.1.2.1.131.1.1.1.3"   # ENTITY-STATE-MIB entStateOper: 1 unknown, 2 disabled, 3 enabled, 4 testing
POWER_SUPPLY_CLASS = 6

# ---- vendor MIBs ---------------------------------------------------------------------------------------------
CISCO_ENVMON_DESCR = "1.3.6.1.4.1.9.9.13.1.5.1.2"   # CISCO-ENVMON-MIB ciscoEnvMonSupplyStatusDescr
CISCO_ENVMON_STATE = "1.3.6.1.4.1.9.9.13.1.5.1.3"   # ciscoEnvMonSupplyState
CISCO_FRU_POWER = "1.3.6.1.4.1.9.9.117.1.1.2.1.2"   # CISCO-ENTITY-FRU-CONTROL-MIB cefcFRUPowerOperStatus
JNX_DESCR = "1.3.6.1.4.1.2636.3.1.13.1.5"           # JUNIPER-MIB jnxOperatingDescr
JNX_STATE = "1.3.6.1.4.1.2636.3.1.13.1.6"           # jnxOperatingState
HW_OPER = "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.5"      # HUAWEI-ENTITY-EXTENT-MIB hwEntityOperStatus
FGT_SENSOR_NAME = "1.3.6.1.4.1.12356.101.4.3.2.1.2"   # FORTINET-FORTIGATE-MIB fgHwSensorEntName
FGT_SENSOR_ALARM = "1.3.6.1.4.1.12356.101.4.3.2.1.4"  # fgHwSensorEntAlarmStatus: 0 false, 1 true

# ciscoEnvMonSupplyState: normal(1) warning(2) critical(3) shutdown(4) notPresent(5) notFunctioning(6)
CISCO_ENVMON = {1: "ok", 2: "fault", 3: "fault", 4: "fault", 5: "absent", 6: "fault"}
# cefcFRUPowerOperStatus: on(2) is the only healthy value; offEnvOther(1), offAdmin(3), failed(8), onButFanFail(9) ...
CISCO_FRU = {2: "ok"}
# jnxOperatingState: unknown(1) running(2) ready(3) reset(4) runningAtFullSpeed(5) down(6) standby(7)
JUNIPER = {1: "unknown", 2: "ok", 3: "ok", 4: "fault", 5: "ok", 6: "fault", 7: "ok"}
# hwEntityOperStatus: notSupported(1) disabled(2) enabled(3) offline(4) up(11) down(12)
HUAWEI = {1: "unknown", 2: "fault", 3: "ok", 4: "fault", 11: "ok", 12: "fault"}
# entStateOper: unknown(1) disabled(2) enabled(3) testing(4)
ENTITY_STATE = {1: "unknown", 2: "fault", 3: "ok", 4: "unknown"}

POWER_WORDS = re.compile(r"\b(?:power|psu|pem|pwr|ps\s?\d)", re.I)
FGT_PSU = re.compile(r"\b(PSU?\s*\d+|PS\d+|Power\s*Supply\s*\d+)", re.I)


def column(walk, base):
    """{row index: value} of one table column (the OID after `base.`)."""
    prefix = base + "."
    return {oid[len(prefix):]: value for oid, value in walk.items() if oid.startswith(prefix)}


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _psu(name, state):
    return {"name": str(name).strip()[:80] or "Power supply", "state": state if state in STATES else "unknown"}


def _entity_power_rows(walk):
    """Row indexes that ENTITY-MIB marks as power supplies, with their names."""
    names, descrs = column(walk, ENT_NAME), column(walk, ENT_DESCR)
    return {i: names.get(i) or descrs.get(i) or f"Power supply {i}"
            for i, cls in column(walk, ENT_CLASS).items() if _int(cls) == POWER_SUPPLY_CLASS}


def _entity_states(walk, status_column, mapping, default="unknown"):
    """Power supplies from ENTITY-MIB rows + one status column indexed the same way (FRU, Huawei, ENTITY-STATE)."""
    status = column(walk, status_column)
    return [_psu(name, mapping.get(_int(status[i]), default)) for i, name in _entity_power_rows(walk).items()
            if i in status]


def cisco_envmon(walk):
    descr = column(walk, CISCO_ENVMON_DESCR)
    return [_psu(descr.get(i, f"Power supply {i}"), CISCO_ENVMON.get(_int(v), "unknown"))
            for i, v in column(walk, CISCO_ENVMON_STATE).items()]


def cisco_fru(walk):
    return _entity_states(walk, CISCO_FRU_POWER, CISCO_FRU, default="fault")   # every other value is "off" or "failed"


def juniper(walk):
    """jnxOperatingTable lists every part of the chassis; keep the power entries (PEM, Power Supply)."""
    descr = column(walk, JNX_DESCR)
    return [_psu(descr[i], JUNIPER.get(_int(v), "unknown")) for i, v in column(walk, JNX_STATE).items()
            if POWER_WORDS.search(str(descr.get(i, "")))]


def huawei(walk):
    return _entity_states(walk, HW_OPER, HUAWEI)


def fortinet(walk):
    """FortiGate reports several sensors per power supply (status, voltage ...): one PSU is faulty when any of
    its sensors is in alarm."""
    names, alarms = column(walk, FGT_SENSOR_NAME), column(walk, FGT_SENSOR_ALARM)
    psus = {}
    for i, name in names.items():
        match = FGT_PSU.search(str(name))
        if not match or i not in alarms:
            continue
        key = re.sub(r"\s+", " ", match.group(1)).upper()
        bad = _int(alarms[i]) == 1
        psus[key] = psus.get(key, False) or bad
    return [_psu(key, "fault" if bad else "ok") for key, bad in sorted(psus.items())]


def entity_state(walk):
    return _entity_states(walk, ENT_STATE_OPER, ENTITY_STATE)


@dataclass(frozen=True)
class Source:
    """One way to read power supplies: the table columns to walk, and the function that reads them."""
    key: str
    columns: tuple
    read: Callable


ENTITY = (ENT_CLASS, ENT_NAME, ENT_DESCR)
CISCO_ENVMON_SRC = Source("cisco-envmon", (CISCO_ENVMON_DESCR, CISCO_ENVMON_STATE), cisco_envmon)
CISCO_FRU_SRC = Source("cisco-fru", ENTITY + (CISCO_FRU_POWER,), cisco_fru)
JUNIPER_SRC = Source("juniper", (JNX_DESCR, JNX_STATE), juniper)
HUAWEI_SRC = Source("huawei", ENTITY + (HW_OPER,), huawei)
FORTINET_SRC = Source("fortinet", (FGT_SENSOR_NAME, FGT_SENSOR_ALARM), fortinet)
ENTITY_STATE_SRC = Source("entity-state", ENTITY + (ENT_STATE_OPER,), entity_state)

# device type (domain.devices.vendors key) -> sources, tried in order
SOURCES = {
    "cisco_ios": (CISCO_ENVMON_SRC, CISCO_FRU_SRC, ENTITY_STATE_SRC),
    "cisco_nxos": (CISCO_FRU_SRC, CISCO_ENVMON_SRC, ENTITY_STATE_SRC),
    "cisco_asa": (CISCO_ENVMON_SRC, ENTITY_STATE_SRC),
    "huawei": (HUAWEI_SRC, ENTITY_STATE_SRC),
    "huawei_smartax": (HUAWEI_SRC, ENTITY_STATE_SRC),
    "juniper_junos": (JUNIPER_SRC, ENTITY_STATE_SRC),
    "fortinet": (FORTINET_SRC, ENTITY_STATE_SRC),
}
DEFAULT_SOURCES = (ENTITY_STATE_SRC,)


def sources_for(device_type):
    return SOURCES.get(device_type, DEFAULT_SOURCES)


def summarize(psus):
    """The Power column for one device: {status, ok, fault, absent, unknown, total, psus}.

    Only devices with two or more power supplies fitted are monitored: with a single supply a power failure
    takes the whole device down, and the Ping column already shows that. Such a device is "single".
    Otherwise status is "fault" when any supply is faulty, "ok" when at least one works and none is faulty,
    "unknown" when no state could be read. total counts the fitted supplies; empty slots are counted apart
    (absent) and are not a fault."""
    psus = [_psu(p.get("name", ""), p.get("state")) for p in psus]
    counts = {s: sum(1 for p in psus if p["state"] == s) for s in STATES}
    total = counts["ok"] + counts["fault"] + counts["unknown"]
    if total < 2:
        status = "single"
    else:
        status = "fault" if counts["fault"] else "ok" if counts["ok"] else "unknown"
    return {"status": status, **counts, "total": total, "psus": psus}


def with_history(summary, expected):
    """Apply what was seen before. expected = most power supplies ever fitted in this device. A device that
    had two supplies and now reports fewer has lost one (pulled out, or no longer detected): that is a fault,
    not a "single" device. Returns (summary, new expected)."""
    expected = max(int(expected or 0), summary["total"])
    if expected >= 2 and summary["total"] < expected:
        missing = expected - summary["total"]
        summary = dict(summary, status="fault", missing=missing)
    return summary, expected


def read_power(device_type, walk_source):
    """Try each source of this vendor in order. walk_source(source) -> {oid: value} (it does the network work).
    Returns (summary, source key) for the first source that finds a power supply, or (None, "")."""
    for source in sources_for(device_type):
        psus = source.read(walk_source(source))
        if psus:
            return summarize(psus), source.key
    return None, ""


# ---- settings --------------------------------------------------------------------------------------------------
VERSIONS = ("2c", "3")
AUTH_PROTOCOLS = ("SHA", "SHA256", "SHA512")
PRIV_PROTOCOLS = ("AES", "AES256", "NONE")    # NONE = authNoPriv: one password, readings not encrypted
MIN_INTERVAL, MAX_INTERVAL = 5, 1440   # minutes between automatic checks


class SettingsError(ValidationError):
    """A bad value in the SNMP form (answered as HTTP 400 with the message)."""


def clean_settings(data, stored):
    """Validate the SNMP form. Secret fields left empty keep the stored value (the browser never sees it).
    Returns the dict to store; raises SettingsError with a message for the user."""
    out = {"snmp_on": "1" if str(data.get("snmp_on", stored.get("snmp_on", "0"))) in ("1", "true", "True") else "0"}
    version = str(data.get("snmp_version", stored.get("snmp_version", "3")))
    if version not in VERSIONS:
        raise SettingsError("SNMP version must be 2c or 3.")
    out["snmp_version"] = version
    try:
        port = int(data.get("snmp_port", stored.get("snmp_port", 161)))
        interval = int(data.get("snmp_interval", stored.get("snmp_interval", 15)))
    except (TypeError, ValueError):
        raise SettingsError("Port and check interval must be whole numbers.")
    if not 1 <= port <= 65535:
        raise SettingsError("SNMP port must be between 1 and 65535.")
    if not MIN_INTERVAL <= interval <= MAX_INTERVAL:
        raise SettingsError(f"Check every must be between {MIN_INTERVAL} and {MAX_INTERVAL} minutes.")
    out["snmp_port"], out["snmp_interval"] = str(port), str(interval)
    for key in ("snmp_community", "snmp_auth_pass", "snmp_priv_pass"):
        value = str(data.get(key) or "")
        if len(value) > 128:
            raise SettingsError("SNMP secrets are limited to 128 characters.")
        out[key] = value if value else stored.get(key, "")
    user = str(data.get("snmp_user", stored.get("snmp_user", ""))).strip()
    if len(user) > 64 or any(c.isspace() for c in user):
        raise SettingsError("SNMPv3 user name: up to 64 characters, no spaces.")
    out["snmp_user"] = user
    auth = str(data.get("snmp_auth_proto", stored.get("snmp_auth_proto", "SHA256")))
    priv = str(data.get("snmp_priv_proto", stored.get("snmp_priv_proto", "AES")))
    if auth not in AUTH_PROTOCOLS or priv not in PRIV_PROTOCOLS:
        raise SettingsError("Choose a supported authentication and privacy protocol.")
    out["snmp_auth_proto"], out["snmp_priv_proto"] = auth, priv
    if priv == "NONE":
        out["snmp_priv_pass"] = ""          # no privacy: nothing to keep
    if out["snmp_on"] == "1":
        if version == "2c" and not out["snmp_community"]:
            raise SettingsError("Enter the SNMP community to turn power monitoring on.")
        if version == "3":
            if not user:
                raise SettingsError("Enter the SNMPv3 user name to turn power monitoring on.")
            if len(out["snmp_auth_pass"]) < 8:
                raise SettingsError("The SNMPv3 authentication password needs at least 8 characters.")
            if priv != "NONE" and len(out["snmp_priv_pass"]) < 8:
                raise SettingsError("The SNMPv3 privacy password needs at least 8 characters "
                                    "(or choose Privacy: None for one password only).")
    return out
