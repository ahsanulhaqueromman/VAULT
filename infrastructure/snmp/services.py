"""Background periodic SNMPv2c inventory & uptime/reboot polling sweep."""
from contextlib import contextmanager
import logging
import sys
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import timedelta
from itertools import islice

from django.conf import settings
from django.db import close_old_connections, connections
from django.db.models import Case, F, Q, Value, When
from django.utils import timezone

from application.snmp.use_cases import SnmpUseCases
from core.alerts import send_alert
from core.netguard import batch_policy
from domain.shared.errors import Conflict, ValidationError
from infrastructure.devices import queries as device_queries
from infrastructure.devices.models import Device
from infrastructure.scheduling.selectors import get_setting
from infrastructure.scheduling.services import put_settings
from infrastructure.scheduling.store import DjangoSettingsStore
from infrastructure.shared.secret_box import FernetSecretBox
from infrastructure.snmp.client import UdpSnmpClient
from infrastructure.snmp.models import SnmpProfile
from infrastructure.snmp import ip_refresh
from infrastructure.snmp.repositories import DjangoRackSyncAdapter, DjangoSnmpRepository

logger = logging.getLogger("dbms")
_POLL_LOCK = threading.Lock()
_SCHEDULER_LEASE_KEY = 0x5641554C54534E50  # independent PostgreSQL session lock
# Failed DB publications must not cause repeated network requests every tick.
_UNSAVED_RETRY_AT = {}


@contextmanager
def _scheduler_lease():
    """Single fleet coordinator across processes without holding a DB transaction.
    The dedicated connection survives regular connection cleanup during a poll.
    Its close (including a process crash) releases the session advisory lock.
    """
    conn = connections["default"].copy()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT pg_try_advisory_lock(%s)", [_SCHEDULER_LEASE_KEY])
            acquired = bool(cursor.fetchone()[0])
        yield acquired
    finally:
        conn.close()


def _bounded_batch(due_ids, claim_ids, cooling_ids, limit):
    """Reserve room for one durable refresh claim, then fill with oldest due
    work. Retain oldest-first order for the regular queue and never duplicate IDs.
    Return remaining regular backlog independently of excluded cooldown entries.
    """
    due_ids = list(dict.fromkeys(i for i in due_ids if i not in cooling_ids))
    claim_ids = list(dict.fromkeys(i for i in claim_ids if i not in cooling_ids))
    if len(claim_ids) > limit:
        raise ValueError("SNMP refresh claim exceeds batch capacity")
    selected = set(claim_ids)
    for device_id in due_ids:
        if len(selected) >= limit:
            break
        selected.add(device_id)
    due_set = set(due_ids)
    ordered = [i for i in due_ids if i in selected] + [i for i in claim_ids if i not in due_set]
    return ordered, len(due_set - selected)


def _configured_client(policy=None):
    return UdpSnmpClient(policy=policy, max_walk_rows=settings.SNMP_MAX_WALK_ROWS,
                         address_walk_packets=settings.SNMP_ADDRESS_WALK_PACKETS,
                         address_walk_seconds=settings.SNMP_ADDRESS_WALK_SECONDS,
                         poll_deadline_seconds=settings.SNMP_POLL_DEADLINE_SECONDS)


def _build_use_cases():
    return SnmpUseCases(
        repo=DjangoSnmpRepository(),
        devices=device_queries,
        client=_configured_client(),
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


def _regular_due_ids(now, interval_min):
    """Select eligible devices whose *own* last attempt is due.

    First failure gets one early retry after five minutes; subsequent failures
    wait the regular interval. Oldest attempts (and never-polled devices) lead
    the queue, so down routers cannot repeatedly jump ahead of healthy ones.
    """
    interval = timedelta(minutes=interval_min)
    retry = timedelta(minutes=min(5, interval_min))
    rows = Device.objects.exclude(snmp__enabled=False)
    if not SnmpProfile.objects.filter(is_default=True).exists():
        # Avoid repeatedly resolving credentials for wholly unconfigured
        # inventory. The use case still validates all actual targets.
        rows = rows.filter(
            Q(snmp__profile_id__isnull=False)
            | (Q(snmp__community_override__isnull=False) & ~Q(snmp__community_override=""))
            | (Q(snmp__username_override__isnull=False) & ~Q(snmp__username_override=""))
        )
    due = (
        Q(snmp__poll_scope_valid=False)
        | Q(snmp__last_poll_at__isnull=True)
        | Q(snmp__last_poll_at__lte=now - interval)
        | Q(snmp__last_status="FAILED", snmp__failed_since=F("snmp__last_poll_at"),
            snmp__last_poll_at__lte=now - retry)
    )
    return list(rows.filter(due).order_by(
        Case(When(snmp__poll_scope_valid=False, then=Value(0)), default=Value(1)),
        F("snmp__last_poll_at").asc(nulls_first=True), "pk").values_list("pk", flat=True))


def snmp_poll_tick():
    """Run one bounded batch. Return True only when the due queue has more work."""
    if sys.is_finalizing() or get_setting("snmp_poll_on") != "1":
        return False
    try:
        interval_min = max(15, min(360, int(get_setting("snmp_poll_minutes") or 30)))
    except (TypeError, ValueError):
        interval_min = 30
    if not _POLL_LOCK.acquire(blocking=False):
        return False
    try:
        with _scheduler_lease() as acquired:
            if acquired:
                return _run_due_batch(interval_min)
            return False
    finally:
        _POLL_LOCK.release()


def _run_due_batch(interval_min):
    claim = None
    backlog = 0
    attempted = 0
    claimed_attempted = 0
    failures = 0
    completed = False
    started = time.monotonic()
    now_ts = time.time()
    try:
        uc = _build_use_cases()
        now = timezone.now()
        due_ids = _regular_due_ids(now, interval_min)
        if ip_refresh.pending():
            _, minutes = uc._ip_window()
            claim = ip_refresh.claim_batch(now, minutes, interval_min)
        claimed_ids = set(claim["ids"]) if claim else set()
        # A save error leaves the DB timestamp unchanged. Cool that device down
        # locally, otherwise a DB outage could hammer it each scheduler tick.
        monotonic_now = time.monotonic()
        for device_id, deadline in list(_UNSAVED_RETRY_AT.items()):
            if deadline <= monotonic_now:
                _UNSAVED_RETRY_AT.pop(device_id, None)
        ordered_ids, backlog = _bounded_batch(
            due_ids, claim["ids"] if claim else [], _UNSAVED_RETRY_AT,
            settings.SNMP_BATCH_DEVICES,
        )
        if not ordered_ids:
            completed = True
            return False
        # Preserve database oldest-first selection, even though the use case
        # resolves configured devices in inventory ID order. A page refresh
        # and the periodic worker never submit the same device twice per batch.
        resolved = dict(uc.due_targets(ordered_ids))
        targets = [(device_id, resolved[device_id]) for device_id in ordered_ids if device_id in resolved]
        # Missing/invalid/decrypt-failed configurations must not hog the oldest
        # positions in every short backlog batch. Retry at the normal cadence.
        for device_id in ordered_ids:
            if device_id not in resolved:
                _UNSAVED_RETRY_AT[device_id] = monotonic_now + interval_min * 60
        if not targets:
            completed = True
            return backlog > 0
        if any(device_id in resolved for device_id in due_ids):
            put_settings({"snmp_poll_last": str(int(now_ts))})
        client = _configured_client(policy=batch_policy(target.ip for _, target in targets))
        # A UI-only refresh remains limited to five workers. A regular due
        # batch is not throttled merely because it also satisfies a refresh.
        has_regular = any(device_id in resolved for device_id in due_ids)
        workers = max(1, min(int(settings.SNMP_WORKERS), len(targets), 64 if has_regular else 5))

        def _poll_one(pair):
            device_id, scheduled_target = pair
            try:
                prev, target, token = uc.prepare_poll(device_id)
                if target.ip != scheduled_target.ip:
                    raise Conflict("Device address changed since scheduling")
            except (Conflict, ValidationError):
                # Configuration changed or was removed while waiting for a worker.
                return device_id, None, "", None, None, None
            except Exception:
                logger.warning("SNMP attempt could not be registered for device %s", device_id, exc_info=True)
                return device_id, None, "", None, None, None
            finally:
                # The attempt transaction is over before UDP traffic. Do not
                # keep per-worker PostgreSQL connections idle on slow routers.
                connections.close_all()
            need_static = not (
                prev and prev.last_status == "OK" and (prev.model_name or prev.os_version) and not prev.reboot_open
            )
            try:
                return device_id, client.poll_inventory(target, include_static=need_static), "", token, target.ip, prev
            except Exception as exc:
                return device_id, None, str(exc), token, target.ip, prev

        close_old_connections()

        health_on = get_setting("snmp_health_alert") != "0"
        reboot_on = get_setting("snmp_reboot_alert") != "0"
        quiet = device_queries.maintenance_ids()
        for device_id, snap, err, token, target_ip, prev in _poll_results(_poll_one, targets, workers):
            if sys.is_finalizing():
                break
            if token is None:
                # A racing configuration change or unavailable attempt store
                # must not cause a rapid retry loop while processing backlog.
                _UNSAVED_RETRY_AT[device_id] = time.monotonic() + 30
                continue
            attempted += 1
            if device_id in claimed_ids:
                claimed_attempted += 1
            if snap is None:
                failures += 1
                logger.info("SNMP poll failed for device %s (%s)", device_id,
                            "timeout" if "timeout" in (err or "").lower() else "failed")
            saved = None
            try:
                saved = uc.record_poll_result(device_id, snapshot=snap, error=err,
                                              expected_ip=target_ip, poll_token=token)
                _UNSAVED_RETRY_AT.pop(device_id, None)
                label = saved.sys_name or target_ip
                ip = target_ip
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
            except Conflict:
                # A newer attempt or settings edit superseded the reading.
                # Never alarm or delay the newly configured device on this basis.
                logger.debug("Discarding superseded SNMP result for device %s", device_id)
            except Exception:
                if saved is None:
                    _UNSAVED_RETRY_AT[device_id] = time.monotonic() + interval_min * 60
                logger.warning("Failed to save SNMP snapshot or report health for device %s", device_id, exc_info=True)
                try:
                    connections.close_all()
                except Exception:
                    pass
        completed = not sys.is_finalizing()
        return completed and backlog > 0
    finally:
        try:
            if claim:
                ip_refresh.finish_batch(claim, claimed_attempted, completed)
            if attempted:
                elapsed = time.monotonic() - started
                logger.info("SNMP batch: attempted=%s failed=%s elapsed=%.1fs completed=%s due_remaining=%s",
                            attempted, failures, elapsed, completed, backlog)
                # Report capacity rather than silently raising concurrency/network load.
                if backlog and attempted and elapsed * backlog / attempted > interval_min * 60:
                    logger.warning("SNMP due backlog may exceed configured cadence: remaining=%s workers=%s; "
                                   "measure device latency and adjust capacity/interval safely",
                                   backlog, settings.SNMP_WORKERS)
        except Exception:
            logger.exception("Could not complete IP refresh")
        try:
            connections.close_all()
        except Exception:
            pass
