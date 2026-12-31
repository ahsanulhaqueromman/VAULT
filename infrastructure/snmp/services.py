"""Background periodic SNMPv2c inventory & uptime/reboot polling sweep."""
import logging
import sys
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from itertools import islice

from django.conf import settings
from django.db import close_old_connections, connections
from django.utils import timezone

from application.snmp.use_cases import SnmpUseCases
from core.alerts import send_alert
from core.netguard import batch_policy
from infrastructure.devices import queries as device_queries
from infrastructure.scheduling.selectors import get_setting
from infrastructure.scheduling.services import put_settings
from infrastructure.scheduling.store import DjangoSettingsStore
from infrastructure.shared.secret_box import FernetSecretBox
from infrastructure.snmp.client import UdpSnmpClient
from infrastructure.snmp import ip_refresh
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


def _poll_results(poll, targets, workers):
    """Keep at most one pending snapshot per worker, even for large inventories."""
    targets = iter(targets)
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dbms-snmp") as pool:
        pending = {pool.submit(poll, item) for item in islice(targets, workers)}
        while pending and not sys.is_finalizing():
            done, pending = wait(pending, return_when=FIRST_COMPLETED)
            while done:
                yield done.pop().result()
                if sys.is_finalizing():
                    return
                item = next(targets, None)
                if item is not None:
                    pending.add(pool.submit(poll, item))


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
    regular_due = now_ts - last_ts >= interval_min * 60
    if not regular_due and not ip_refresh.pending():
        return
    if not _POLL_LOCK.acquire(blocking=False):
        return
    claim = None
    attempted = 0
    completed = False
    try:
        uc = _build_use_cases()
        if regular_due:
            targets = uc.due_targets()
            put_settings({"snmp_poll_last": str(int(now_ts))})
        else:
            now, minutes = uc._ip_window()
            claim = ip_refresh.claim_batch(now, minutes, interval_min)
            if not claim:
                return
            targets = uc.due_targets(claim["ids"])
        if not targets:
            completed = True
            return
        cfgs = uc.repo.list_device_snmp([d_id for d_id, _ in targets])
        client = UdpSnmpClient(policy=batch_policy(target.ip for _, target in targets))
        workers = max(1, min(int(settings.SNMP_WORKERS), len(targets), 5 if claim else 64))

        def _poll_one(pair):
            device_id, target = pair
            prev = cfgs.get(device_id)
            need_static = not (
                prev and prev.last_status == "OK" and (prev.model_name or prev.os_version) and not prev.reboot_open
            )
            try:
                return device_id, client.poll_inventory(target, include_static=need_static), ""
            except Exception as exc:
                return device_id, None, str(exc)

        close_old_connections()

        targets_by_id = {d_id: target for d_id, target in targets}
        health_on = get_setting("snmp_health_alert") != "0"
        reboot_on = get_setting("snmp_reboot_alert") != "0"
        quiet = device_queries.maintenance_ids()
        for device_id, snap, err in _poll_results(_poll_one, targets, workers):
            if sys.is_finalizing():
                break
            attempted += 1
            try:
                prev = cfgs.get(device_id)
                target = targets_by_id[device_id]
                saved = uc.record_poll_result(device_id, snapshot=snap, error=err, expected_ip=target.ip)
                label = saved.sys_name or (target.ip if target else f"device-{device_id}")
                ip = target.ip if target else ""
                if device_id in quiet:
                    continue
                if health_on:
                    if saved.psu_alert_open and not (prev and prev.psu_alert_open):
                        send_alert(
                            f"VAULT SNMP PSU Fault: {label} ({ip})",
                            f"Power supply down on {label} ({ip}): {saved.psu_on}/{saved.psu_total} ON ({saved.psu_detail})",
                            dedup_key=f"snmp:psu:{device_id}",
                        )
                    # CSS inventory visibility is a dashboard/bell warning only;
                    # it is not a confirmed chassis-module fault to email.
                    if (saved.slot_alert_open and getattr(saved, "stack_source", "") != "css-presence"
                            and not (prev and prev.slot_alert_open)):
                        send_alert(
                            f"VAULT SNMP Slot/Module Fault: {label} ({ip})",
                            f"Chassis slot/module fault on {label} ({ip}): {saved.slot_on}/{saved.slot_total} OK ({saved.slot_detail})",
                            dedup_key=f"snmp:slot:{device_id}",
                        )
                    if saved.temp_alert_open and not (prev and prev.temp_alert_open):
                        send_alert(
                            f"VAULT SNMP Temperature High: {label} ({ip})",
                            f"Temperature threshold exceeded on {label} ({ip}): {saved.temperature_c}°C ({saved.temperature_detail})",
                            dedup_key=f"snmp:temp:{device_id}",
                        )
                    if saved.cpu_alert_open and not (prev and prev.cpu_alert_open):
                        send_alert(
                            f"VAULT SNMP High CPU: {label} ({ip})",
                            f"High CPU utilization on {label} ({ip}): {saved.cpu_percent}%",
                            dedup_key=f"snmp:cpu:{device_id}",
                        )
                if reboot_on and saved.reboot_open and not (prev and prev.reboot_open):
                    send_alert(
                        f"VAULT SNMP Reboot Detected: {label} ({ip})",
                        f"Unexpected SNMP uptime reset detected on {label} ({ip})",
                        dedup_key=f"snmp:reboot:{device_id}",
                    )
            except Exception:
                logger.warning("Failed to save SNMP snapshot for device %s", device_id, exc_info=True)
                try:
                    connections.close_all()
                except Exception:
                    pass
        completed = not sys.is_finalizing()
    finally:
        try:
            if claim:
                ip_refresh.finish_batch(claim, attempted, completed)
            elif regular_due and completed and ip_refresh.pending():
                ip_refresh.finish_sweep(now_ts, attempted)
        except Exception:
            logger.exception("Could not complete IP refresh")
        try:
            connections.close_all()
        except Exception:
            pass
        _POLL_LOCK.release()
