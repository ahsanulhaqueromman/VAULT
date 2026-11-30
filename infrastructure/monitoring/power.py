"""Power monitoring - SNMP settings, the power supply sweep and the Power column data.

Which tables to read and how to read them is in domain/monitoring/power.py; the SNMP network work is in
snmp_client.py. Only devices with two or more power supplies are monitored (a single supply that fails takes
the device down, which the Ping column shows).
"""
import logging
import threading
import time
from datetime import datetime, timezone as dt_timezone

from django.db import transaction
from django.utils import timezone

from core import crypto
from domain.monitoring import power as rules
from infrastructure.devices.models import Device
from infrastructure.monitoring.models import PowerStatus
from infrastructure.scheduling.models import AppSetting

logger = logging.getLogger("dbms")

DEFAULTS = {"snmp_on": "0", "snmp_version": "3", "snmp_port": "161", "snmp_interval": "15",
            "snmp_community": "", "snmp_user": "", "snmp_auth_proto": "SHA256", "snmp_auth_pass": "",
            "snmp_priv_proto": "AES", "snmp_priv_pass": ""}
SECRETS = ("snmp_community", "snmp_auth_pass", "snmp_priv_pass")    # kept encrypted, never sent to the browser
LAST_KEY = "snmp_last"            # time.time() of the last finished sweep
_RUN_LOCK = threading.Lock()      # one sweep at a time (automatic or "Check now")


# ---- settings ---------------------------------------------------------------------------------------------------
def _stored():
    """Stored SNMP settings with secrets decrypted (server side only)."""
    rows = dict(AppSetting.objects.filter(key__in=[*DEFAULTS, LAST_KEY]).values_list("key", "value"))
    out = {k: rows.get(k, v) for k, v in DEFAULTS.items()}
    for key in SECRETS:
        try:
            out[key] = crypto.decrypt(out[key])
        except Exception:
            out[key] = ""             # a key that cannot be read again must simply be entered again
    out[LAST_KEY] = rows.get(LAST_KEY, "")
    return out


def settings_for_page():
    """The Settings card: every value except the secrets, which are only reported as set / not set."""
    s = _stored()
    out = {k: v for k, v in s.items() if k not in SECRETS and k != LAST_KEY}
    out.update({f"has_{k[5:]}": bool(s[k]) for k in SECRETS})
    out.update(_summary(), running=_RUN_LOCK.locked(), pysnmp=_pysnmp_ok())
    last = float(s[LAST_KEY] or 0)
    out["last_check"] = timezone.localtime(datetime.fromtimestamp(last, tz=dt_timezone.utc)).isoformat() if last else ""
    return out


def save_settings(data):
    """Validate and store the SNMP form; raises domain SettingsError with a message for the user."""
    stored = _stored()
    clean = rules.clean_settings(data, stored)
    with transaction.atomic():
        for key, value in clean.items():
            AppSetting.objects.update_or_create(key=key, defaults={"value": crypto.encrypt(value) if key in SECRETS else value})
    return clean["snmp_on"] == "1"


def _credentials(s):
    from infrastructure.monitoring.snmp_client import Credentials
    return Credentials(version=s["snmp_version"], port=int(s["snmp_port"]), community=s["snmp_community"],
                       user=s["snmp_user"], auth_proto=s["snmp_auth_proto"], auth_pass=s["snmp_auth_pass"],
                       priv_proto=s["snmp_priv_proto"], priv_pass=s["snmp_priv_pass"])


def _pysnmp_ok():
    try:
        import pysnmp  # noqa: F401
        return True
    except ImportError:
        return False


# ---- the sweep ----------------------------------------------------------------------------------------------------
async def _read_device(engine, job):
    """(summary or None, source key) for one device: the vendor's sources in order, the first that finds a
    power supply wins."""
    from infrastructure.monitoring.snmp_client import walk_columns
    creds, ip, device_type = job
    for source in rules.sources_for(device_type):
        psus = source.read(await walk_columns(engine, creds, ip, source.columns))
        if psus:
            return rules.summarize(psus), source.key
    return None, ""


def check_power(device_ids=None):
    """Read the power supplies of these devices (all when None) and store the result. Returns the number of
    devices checked, or -1 when a sweep is already running."""
    if not _RUN_LOCK.acquire(blocking=False):
        return -1
    try:
        s = _stored()
        if not _pysnmp_ok():
            logger.warning("Power monitoring: the pysnmp package is not installed")
            return 0
        from infrastructure.monitoring.snmp_client import run_many
        creds = _credentials(s)
        qs = Device.objects.all() if device_ids is None else Device.objects.filter(pk__in=device_ids)
        devices = list(qs.values_list("id", "ip", "device_type"))
        results = run_many([(creds, ip, kind) for _id, ip, kind in devices], _read_device)
        _store(devices, results)
        AppSetting.objects.update_or_create(key=LAST_KEY, defaults={"value": str(time.time())})
        return len(devices)
    finally:
        _RUN_LOCK.release()


def _store(devices, results):
    now = timezone.now()
    previous = {p.device_id: p for p in PowerStatus.objects.filter(device_id__in=[d[0] for d in devices])}
    for (device_id, _ip, _kind), result in zip(devices, results):
        row = previous.get(device_id) or PowerStatus(device_id=device_id)
        before = row.status if row.pk else None
        if isinstance(result, Exception):
            # no answer: keep the last known supplies, say why this check failed
            row.error = str(result)[:200] or result.__class__.__name__
            if not row.pk:
                row.status = "unknown"
        else:
            summary, source = result
            if summary is None:
                row.status, row.ok, row.fault, row.absent, row.total, row.psus, row.source = "unknown", 0, 0, 0, 0, [], ""
                row.error = "The device answered, but reports no power supplies over SNMP"
            else:
                summary, row.expected = rules.with_history(summary, row.expected)
                row.status, row.ok, row.fault, row.absent = summary["status"], summary["ok"], summary["fault"], summary["absent"]
                row.total, row.psus, row.source, row.error = summary["total"], summary["psus"], source, ""
        row.checked_at = now
        if row.status != before:
            row.changed_at = now
            if row.status == "fault":
                logger.warning("Power supply fault on device %s: %s", device_id, row.psus)
        row.save()


def start_check(device_ids=None):
    """Run a sweep in the background (the "Check now" button). False when one is already running."""
    if _RUN_LOCK.locked():
        return False
    from django.db import connections

    def run():
        try:
            check_power(device_ids)
        except Exception:
            logger.exception("Power check failed")
        finally:
            connections.close_all()
    threading.Thread(target=run, name="power-check", daemon=True).start()
    return True


def power_tick():
    """Background loop (config/background.py, every minute): sweep when monitoring is on and due."""
    s = _stored()
    if s["snmp_on"] != "1":
        return
    if time.time() - float(s[LAST_KEY] or 0) >= int(s["snmp_interval"]) * 60:
        check_power()


# ---- reads ----------------------------------------------------------------------------------------------------------
def power_map():
    """{device id: Power column data} for every checked device."""
    out = {}
    for p in PowerStatus.objects.all():
        out[p.device_id] = {"status": p.status, "ok": p.ok, "fault": p.fault, "absent": p.absent, "total": p.total,
                            "expected": p.expected, "psus": p.psus, "error": p.error,
                            "checked": timezone.localtime(p.checked_at).isoformat(),
                            "changed": timezone.localtime(p.changed_at).isoformat()}
    return out


def _summary():
    rows = list(PowerStatus.objects.values_list("status", flat=True))
    return {"monitored": sum(1 for s in rows if s in ("ok", "fault")), "faults": rows.count("fault"),
            "single": rows.count("single"), "no_data": rows.count("unknown")}
