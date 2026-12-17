"""Background periodic SNMPv2c inventory & uptime/reboot polling sweep."""
import logging
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from django.conf import settings
from django.db import connections
from django.utils import timezone

from application.snmp.use_cases import SnmpUseCases
from infrastructure.devices import queries as device_queries
from infrastructure.scheduling.selectors import get_setting
from infrastructure.scheduling.services import put_settings
from infrastructure.scheduling.store import DjangoSettingsStore
from infrastructure.shared.secret_box import FernetSecretBox
from infrastructure.snmp.client import UdpSnmpClient
from infrastructure.snmp.repositories import DjangoRackSyncAdapter, DjangoSnmpRepository

logger = logging.getLogger("dbms")
_POLL_LOCK = threading.Lock()


def _build_use_cases():
    return SnmpUseCases(
        repo=DjangoSnmpRepository(),
        devices=device_queries,
        client=UdpSnmpClient(),
        box=FernetSecretBox(),
        clock=timezone.now,
        rack_sync=DjangoRackSyncAdapter(),
        settings_store=DjangoSettingsStore(),
    )


def snmp_poll_tick():
    """Run one periodic SNMPv2c inventory + uptime sweep when enabled in System Settings."""
    if sys.is_finalizing():
        return
    if get_setting("snmp_poll_on") != "1":
        return
    try:
        interval_min = max(15, int(get_setting("snmp_poll_minutes") or 30))
    except (TypeError, ValueError):
        interval_min = 30
    try:
        last_ts = float(get_setting("snmp_poll_last") or 0)
    except (TypeError, ValueError):
        last_ts = 0.0
    now_ts = time.time()
    if now_ts - last_ts < interval_min * 60:
        return
    if not _POLL_LOCK.acquire(blocking=False):
        return
    try:
        uc = _build_use_cases()
        targets = uc.due_targets()
        put_settings({"snmp_poll_last": str(int(now_ts))})
        if not targets:
            return
        client = UdpSnmpClient()
        workers = max(1, min(int(getattr(settings, "SNMP_WORKERS", 16)), len(targets)))

        def _poll_one(pair):
            device_id, target = pair
            try:
                return device_id, client.poll_inventory(target), ""
            except Exception as exc:
                return device_id, None, str(exc)

        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dbms-snmp") as pool:
            results = list(pool.map(_poll_one, targets))

        for device_id, snap, err in results:
            if sys.is_finalizing():
                break
            try:
                uc.record_poll_result(device_id, snapshot=snap, error=err)
            except Exception:
                logger.warning("Failed to save SNMP snapshot for device %s", device_id, exc_info=True)
    finally:
        try:
            connections.close_all()
        except Exception:
            pass
        _POLL_LOCK.release()
