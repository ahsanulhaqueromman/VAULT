"""Coalesced, bounded IP freshness requests, consumed by the existing SNMP worker."""

import json
import time
import uuid
from datetime import datetime, timedelta, timezone as utc

from django.db.models import Exists, OuterRef, Q

from infrastructure.devices.models import Device
from infrastructure.scheduling.selectors import get_setting
from infrastructure.scheduling.services import put_settings
from infrastructure.shared.db_locks import advisory_xact_lock
from infrastructure.snmp.ip_report import _current

_KEY = "snmp_ip_refresh_state"
_LOCK = 0x56414642534E4950
_BATCH = 64
_COOLDOWN = 60
_LEASE = 1800


def _state():
    try:
        state = json.loads(get_setting(_KEY) or "{}")
        return state if isinstance(state, dict) else {}
    except (TypeError, ValueError):
        return {}


def _save(state):
    put_settings({_KEY: json.dumps(state, separators=(",", ":"))})


def _public(state):
    return {
        "status": state.get("status", "idle"),
        "attempted": state.get("attempted", 0),
        "examined": state.get("examined", 0),
    }


def status():
    if get_setting("snmp_poll_on") != "1":
        return {"status": "disabled", "attempted": 0, "examined": 0}
    return _public(_state())


def request():
    """An operator page visit queues one shared refresh; no device I/O here."""
    if get_setting("snmp_poll_on") != "1":
        return status()
    with advisory_xact_lock(_LOCK):
        now = time.time()
        state = _state()
        if state.get("status") in ("queued", "running"):
            return _public(state)
        if now - state.get("finished", 0) < _COOLDOWN:
            return _public(state)
        state = {
            "status": "queued",
            "requested": now,
            "cursor": 0,
            "attempted": 0,
            "examined": 0,
            "lease_until": 0,
            "claim": "",
        }
        _save(state)
        return _public(state)


def pending():
    return _state().get("status") in ("queued", "running")


def finish_sweep(started, attempted):
    """A complete fleet sweep covers refresh requests already queued at its start."""
    with advisory_xact_lock(_LOCK):
        state = _state()
        if state.get("status") not in ("queued", "running") or state.get("requested", 0) > started:
            return
        if state.get("claim") and state.get("lease_until", 0) > time.time():
            return
        state.update(status="complete", finished=time.time(), claim="", lease_until=0,
                     attempted=state["attempted"] + attempted, examined=state["examined"] + attempted)
        _save(state)


def claim_batch(now, minutes, interval_min):
    """Select only missing/stale devices, skipping recently attempted or disabled ones.

    The cursor avoids repeatedly examining unconfigured devices. Old requests never
    re-poll newly collected devices; the original per-device polling cadence is
    also the retry cooldown for failed/no-address readings.
    """
    with advisory_xact_lock(_LOCK):
        state = _state()
        if state.get("status") not in ("queued", "running") or state.get("lease_until", 0) > time.time():
            return None
        if get_setting("snmp_poll_on") != "1":
            return None
        since = now - timedelta(minutes=minutes)
        requested = datetime.fromtimestamp(state["requested"], tz=utc.utc)
        cutoff = min(requested, now - timedelta(minutes=max(15, interval_min)))
        current = _current(since, now).filter(device_id=OuterRef("pk"))
        ids = list(
            Device.objects.filter(pk__gt=state.get("cursor", 0))
            .exclude(snmp__enabled=False)
            .filter(~Exists(current))
            .filter(Q(snmp__poll_scope_valid=False) | Q(snmp__last_poll_at__isnull=True) | Q(snmp__last_poll_at__lt=cutoff))
            .order_by("pk")
            .values_list("pk", flat=True)[: _BATCH + 1]
        )
        if not ids:
            state.update(status="complete", finished=time.time(), claim="", lease_until=0)
            _save(state)
            return None
        selected = ids[:_BATCH]
        token = uuid.uuid4().hex
        state.update(status="running", claim=token, lease_until=time.time() + _LEASE)
        _save(state)
        return {"token": token, "ids": selected, "cursor": selected[-1], "last": len(ids) <= _BATCH}


def finish_batch(claim, attempted, completed):
    """Release the durable claim; only committed progress advances the cursor."""
    with advisory_xact_lock(_LOCK):
        state = _state()
        if not claim or state.get("claim") != claim["token"]:
            return
        state.update(status="queued", claim="", lease_until=0)
        if completed:
            state["cursor"] = claim["cursor"]
            state["examined"] += len(claim["ids"])
            state["attempted"] += attempted
            if claim["last"]:
                state.update(status="complete", finished=time.time())
        _save(state)
