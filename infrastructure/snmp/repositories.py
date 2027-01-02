"""SNMPv2c Django ORM repositories and Rack hardware sync adapter."""
from hashlib import sha256
from secrets import token_hex

from django.core.paginator import Paginator
from django.db import IntegrityError, connection, transaction
from django.db.models import Case, Count, F, Max, Q, Sum, When

from domain.racks.rules import MAX_ITEM_PORTS
from domain.shared.errors import Conflict
from domain.snmp.entities import DeviceSnmp, SnmpProfile
from domain.snmp.rules import replaced
from infrastructure.devices import operations
from infrastructure.devices.models import PortReading, Replacement
from infrastructure.devices.models import Device as DeviceRow
from infrastructure.racks.models import RackItem
from infrastructure.snmp import ip_report
from infrastructure.snmp.models import DeviceSnmp as DeviceSnmpRow
from infrastructure.snmp.models import SnmpProfile as SnmpProfileRow


def _to_profile_entity(row, device_count=None) -> SnmpProfile:
    cnt = getattr(row, "device_count", None) if device_count is None else device_count
    return SnmpProfile(
        id=row.pk,
        name=row.name,
        community=row.community,
        port=row.port,
        timeout_s=row.timeout_s,
        retries=row.retries,
        is_default=row.is_default,
        notes=row.notes,
        created_at=row.created_at,
        device_count=int(cnt or 0),
        version=row.version or "v2c",
        sec_level=row.sec_level or "authPriv",
        username=row.username or "",
        auth_protocol=row.auth_protocol or "SHA-256",
        auth_password=row.auth_password or "",
        priv_protocol=row.priv_protocol or "AES",
        priv_password=row.priv_password or "",
        context_name=row.context_name or "",
    )


def _to_device_entity(row) -> DeviceSnmp:
    has_prof = bool(row.profile_id and row.profile)
    return DeviceSnmp(
        device_id=row.device_id,
        enabled=row.enabled,
        profile_id=row.profile_id,
        profile_name=row.profile.name if has_prof else "",
        community_override=row.community_override,
        port_override=row.port_override,
        sys_name=row.sys_name,
        sys_descr=row.sys_descr,
        sys_object_id=row.sys_object_id,
        sys_location=row.sys_location,
        sys_contact=row.sys_contact,
        model_name=row.model_name,
        serial_number=row.serial_number,
        os_version=row.os_version,
        uptime_cs=row.uptime_cs,
        last_poll_at=row.last_poll_at,
        poll_scope_valid=row.poll_scope_valid,
        failed_since=row.failed_since,
        last_status=row.last_status,
        last_error=row.last_error,
        port_count=row.port_count,
        ports_up=row.ports_up,
        ports_other=row.ports_other,
        psu_total=row.psu_total,
        psu_on=row.psu_on,
        psu_detail=row.psu_detail,
        slot_total=row.slot_total,
        slot_on=row.slot_on,
        slot_detail=row.slot_detail,
        stack_inventory=row.stack_inventory or {},
        cpu_percent=row.cpu_percent,
        temperature_c=row.temperature_c,
        temperature_detail=row.temperature_detail,
        psu_alert_open=row.psu_alert_open,
        slot_alert_open=row.slot_alert_open,
        cpu_alert_open=row.cpu_alert_open,
        temp_alert_open=row.temp_alert_open,
        reboot_detected_at=row.reboot_detected_at,
        reboot_prev_uptime_cs=row.reboot_prev_uptime_cs,
        reboot_ack_at=row.reboot_ack_at,
        profile_version=(row.profile.version or "v2c") if has_prof else "",
        version_override=row.version_override or "",
        sec_level_override=row.sec_level_override or "",
        username_override=row.username_override or "",
        auth_protocol_override=row.auth_protocol_override or "",
        auth_password_override=row.auth_password_override or "",
        priv_protocol_override=row.priv_protocol_override or "",
        priv_password_override=row.priv_password_override or "",
        context_override=row.context_override or "",
    )


# Shared for registering an attempt; exclusive for editing a profile. A
# profile mutation must not miss an SNMP row newly created by begin_poll.
# The locks cover only database transactions, never device/network I/O.
_PROFILE_EDIT_LOCK = 0x5641554C534E4D50
_PROFILE_SCOPE_FIELDS = ("version", "community", "sec_level", "username", "auth_protocol",
                         "auth_password", "priv_protocol", "priv_password", "context_name",
                         "port", "timeout_s", "retries")


def _profile_scope_lock(*, shared=False):
    with connection.cursor() as cursor:
        function = "pg_advisory_xact_lock_shared" if shared else "pg_advisory_xact_lock"
        cursor.execute(f"SELECT {function}(%s)", [_PROFILE_EDIT_LOCK])


def _invalidate_ip_reads(rows):
    # Preserve existing measurement data and history, but exclude it from
    # current IP evidence and make the new scope due for an immediate poll.
    # Revoking the attempt token also discards any old collection still in flight.
    if rows.update(poll_scope_valid=False, poll_token="", ip_v4_complete=False,
                   ip_v6_complete=False, ip_snapshot_context=""):
        from infrastructure.snmp.models import IpAnalysis
        IpAnalysis.objects.filter(pk=1).delete()


class DjangoSnmpRepository:
    def list_profiles(self):
        rows = SnmpProfileRow.objects.annotate(device_count=Count("devices")).order_by("-is_default", "name", "id")
        return [_to_profile_entity(r) for r in rows]

    def get_profile(self, profile_id):
        row = SnmpProfileRow.objects.annotate(device_count=Count("devices")).filter(pk=profile_id).first()
        return _to_profile_entity(row) if row else None

    def get_default_profile(self):
        row = SnmpProfileRow.objects.filter(is_default=True).order_by("id").first()
        return _to_profile_entity(row, 0) if row else None

    def profile_name_in_use(self, name, exclude_id=None):
        qs = SnmpProfileRow.objects.filter(name__iexact=name)
        if exclude_id is not None:
            qs = qs.exclude(pk=exclude_id)
        return qs.exists()

    def save_profile(self, profile):
        fields = {
            "name": profile.name,
            "version": profile.version or "v2c",
            "community": profile.community or "",
            "sec_level": profile.sec_level or "authPriv",
            "username": (profile.username or "")[:128],
            "auth_protocol": profile.auth_protocol or "SHA-256",
            "auth_password": profile.auth_password or "",
            "priv_protocol": profile.priv_protocol or "AES",
            "priv_password": profile.priv_password or "",
            "context_name": (profile.context_name or "")[:128],
            "port": profile.port,
            "timeout_s": profile.timeout_s,
            "retries": profile.retries,
            "is_default": profile.is_default,
            "notes": profile.notes,
        }
        try:
            with transaction.atomic():
                _profile_scope_lock()
                previous = SnmpProfileRow.objects.filter(pk=profile.id).first() if profile.id else None
                old_default = SnmpProfileRow.objects.filter(is_default=True).order_by("id").first()
                if profile.is_default:
                    qs = SnmpProfileRow.objects.filter(is_default=True)
                    if profile.id is not None:
                        qs = qs.exclude(pk=profile.id)
                    qs.update(is_default=False, live_generation=F("live_generation") + 1)
                if profile.id is None:
                    row = SnmpProfileRow.objects.create(**fields)
                    profile.id = row.pk
                    profile.created_at = row.created_at
                else:
                    SnmpProfileRow.objects.filter(pk=profile.id).update(**fields)
                # Name/notes edits do not change the polled scope. An explicit
                # profile and an inherited default can both supply credentials,
                # port and retry policy even for a device with overrides.
                changed = previous is not None and any(
                    getattr(previous, key) != fields[key] for key in _PROFILE_SCOPE_FIELDS
                )
                new_default = SnmpProfileRow.objects.filter(is_default=True).order_by("id").first()
                default_changed = getattr(old_default, "pk", None) != getattr(new_default, "pk", None)
                if changed or default_changed:
                    SnmpProfileRow.objects.filter(pk=profile.id).update(live_generation=F("live_generation") + 1)
                affected = Q(profile_id=profile.id) if changed else Q(pk__in=[])
                if default_changed or (changed and new_default and new_default.pk == profile.id):
                    affected |= Q(profile__isnull=True)
                _invalidate_ip_reads(DeviceSnmpRow.objects.filter(affected))
        except IntegrityError as exc:
            raise Conflict(f"SNMP profile '{profile.name}' already exists", field="name") from exc
        return profile

    @transaction.atomic
    def delete_profile(self, profile_id):
        _profile_scope_lock()
        profile = SnmpProfileRow.objects.filter(pk=profile_id).first()
        if profile:
            affected = Q(profile_id=profile_id)
            if profile.is_default:
                affected |= Q(profile__isnull=True)
            _invalidate_ip_reads(DeviceSnmpRow.objects.filter(affected))
            profile.delete()

    @transaction.atomic
    def begin_poll(self, device_id, expected_ip):
        # The row fence is registered before resolving the target/collecting.
        # A newer manual/automatic poll wins even if the older one completes last.
        _profile_scope_lock(shared=True)
        device = DeviceRow.objects.select_for_update().filter(pk=device_id).first()
        if device is None or device.ip != expected_ip:
            raise Conflict("Device address changed during polling. Refresh and try again.")
        cfg, _ = DeviceSnmpRow.objects.select_for_update().get_or_create(device_id=device_id)
        if not cfg.enabled:
            raise Conflict("SNMP polling is disabled on this device")
        cfg.poll_token = token_hex(16)
        cfg.save(update_fields=["poll_token"])
        return cfg.poll_token

    def get_device_snmp(self, device_id):
        row = DeviceSnmpRow.objects.select_related("profile").filter(device_id=device_id).first()
        return _to_device_entity(row) if row else None

    def list_device_snmp(self, device_ids=None):
        qs = DeviceSnmpRow.objects.select_related("profile")
        if device_ids is not None:
            ids = list(device_ids)
            if not ids:
                return {}
            qs = qs.filter(device_id__in=ids)
        return {row.device_id: _to_device_entity(row) for row in qs}

    def live_port_window(self, eligible, page, size):
        # Live ports belong to an immutable, operator-specific poll. Query its
        # ordered eligibility flags without sending descriptions or mixing
        # the live snapshot with a newer background PortReading collection.
        from django.db import connection

        with connection.cursor() as cursor:
            cursor.execute("""
                WITH matches AS MATERIALIZED (
                    SELECT pos - 1 AS idx
                    FROM unnest(%s::boolean[]) WITH ORDINALITY AS ports(hit, pos)
                    WHERE hit
                ), totals AS (SELECT count(*) AS n FROM matches)
                SELECT n, ARRAY(
                    SELECT idx FROM matches ORDER BY idx LIMIT %s
                    OFFSET least(%s, greatest(0, (n - 1) / %s)) * %s
                ) FROM totals
            """, [eligible, size, min(page - 1, len(eligible)), size, size])
            return cursor.fetchone()

    @transaction.atomic
    def live_scope(self, device_id, ip):
        # Resolve the target and its version together. Profile writers take the
        # exclusive advisory lock, settings and replacement writers lock Device.
        _profile_scope_lock(shared=True)
        device = DeviceRow.objects.select_for_update().filter(pk=device_id, ip=ip).first()
        if not device:
            raise Conflict("Device address changed; refresh live inventory")
        row = DeviceSnmpRow.objects.select_related("profile").filter(device_id=device_id).first()
        if row and not row.enabled:
            raise Conflict("SNMP configuration changed; refresh live inventory")
        profile = row.profile if row and row.profile_id else SnmpProfileRow.objects.filter(
            is_default=True).order_by("id").first()
        # Keep raw secrets out of cache keys. Include effective settings as
        # well as revisions so out-of-band edits also invalidate a live read.
        overrides = tuple(getattr(row, field.name) for field in DeviceSnmpRow._meta.fields
                          if field.name.endswith("_override")) if row else ()
        settings = tuple(getattr(profile, key) for key in _PROFILE_SCOPE_FIELDS) if profile else ()
        generation = (ip, device.live_generation, getattr(profile, "pk", None),
                      getattr(profile, "live_generation", None),
                      sha256(repr((overrides, settings)).encode()).digest())
        return (generation, _to_device_entity(row) if row else None,
                _to_profile_entity(profile, 0) if profile else None)

    @transaction.atomic
    def save_live_ports(self, device_id, ip, ports, at, counts=None, *, expected_scope):
        if self.live_scope(device_id, ip)[0] != expected_scope:
            raise Conflict("SNMP configuration changed; refresh live inventory")
        if operations.update_ports(device_id, ip, ports, at, live=True) and counts:
            DeviceSnmpRow.objects.filter(device_id=device_id).update(port_count=counts[0], ports_up=counts[1], ports_other=counts[2])

    def search_ips(self, **options):
        return ip_report.search_ips(**options)

    def duplicate_counts(self, since, now, *, coverage=False):
        return ip_report.current_summary(since, now)

    def duplicate_ips(self, **options):
        return ip_report.duplicate_ips(**options)

    def change_ignore(self, **options):
        return ip_report.change_ignore(**options)

    def missing_ip_devices(self, **options):
        return ip_report.missing_devices(**options)

    def save_device_snmp(self, cfg, *, expected_ip=None, snapshot=None, is_poll=False, reset_snapshot=False,
                         poll_token=None):
        settings = {
            "enabled": cfg.enabled,
            "profile_id": cfg.profile_id,
            "community_override": cfg.community_override or "",
            "port_override": cfg.port_override,
            "version_override": (cfg.version_override or "")[:8],
            "sec_level_override": (cfg.sec_level_override or "")[:16],
            "username_override": (cfg.username_override or "")[:128],
            "auth_protocol_override": (cfg.auth_protocol_override or "")[:16],
            "auth_password_override": cfg.auth_password_override or "",
            "priv_protocol_override": (cfg.priv_protocol_override or "")[:16],
            "priv_password_override": cfg.priv_password_override or "",
            "context_override": (cfg.context_override or "")[:128],
        }
        inventory = snapshot.ip_inventory if snapshot is not None else None
        complete = inventory.complete_families if inventory is not None else ()
        defaults = {
            "poll_token": "",
            "poll_scope_valid": True,
            "ip_v4_complete": 4 in complete,
            "ip_v6_complete": 6 in complete,
            "ip_authority_incomplete": inventory is None or inventory.authority_incomplete,
            "ip_snapshot_context": inventory.context if inventory is not None else "",
            "sys_name": cfg.sys_name[:255],
            "sys_descr": cfg.sys_descr,
            "sys_object_id": cfg.sys_object_id[:128],
            "sys_location": cfg.sys_location[:255],
            "sys_contact": cfg.sys_contact[:255],
            "model_name": cfg.model_name[:160],
            "serial_number": cfg.serial_number[:120],
            "os_version": cfg.os_version[:160],
            "uptime_cs": max(0, min(9223372036854775807, int(cfg.uptime_cs))) if cfg.uptime_cs is not None else None,
            "last_poll_at": cfg.last_poll_at,
            "failed_since": None,
            "last_status": cfg.last_status[:16],
            "last_error": cfg.last_error[:255],
            "port_count": max(0, min(2147483647, int(cfg.port_count or 0))),
            "ports_other": max(0, min(2147483647, int(cfg.ports_other or 0))),
            "ports_up": max(0, min(2147483647, int(cfg.ports_up or 0))),
            "psu_total": max(0, min(65535, int(cfg.psu_total or 0))),
            "psu_on": max(0, min(65535, int(cfg.psu_on or 0))),
            "psu_detail": (cfg.psu_detail or "")[:255],
            "slot_total": max(0, min(65535, int(cfg.slot_total or 0))),
            "slot_on": max(0, min(65535, int(cfg.slot_on or 0))),
            "slot_detail": (cfg.slot_detail or "")[:512],
            "stack_inventory": cfg.stack_inventory,
            "cpu_percent": max(0, min(100, int(cfg.cpu_percent))) if cfg.cpu_percent is not None else None,
            "temperature_c": max(-40, min(150, int(cfg.temperature_c))) if cfg.temperature_c is not None else None,
            "temperature_detail": (cfg.temperature_detail or "")[:255],
            "psu_alert_open": bool(cfg.psu_alert_open),
            "slot_alert_open": bool(cfg.slot_alert_open),
            "cpu_alert_open": bool(cfg.cpu_alert_open),
            "temp_alert_open": bool(cfg.temp_alert_open),
            "reboot_detected_at": cfg.reboot_detected_at,
            "reboot_prev_uptime_cs": (
                max(0, min(9223372036854775807, int(cfg.reboot_prev_uptime_cs)))
                if cfg.reboot_prev_uptime_cs is not None else None
            ),
        }
        with transaction.atomic():
            # All writers take the same device/measurement locks; settings cannot
            # interleave with the token check and publication.
            device = DeviceRow.objects.select_for_update().filter(pk=cfg.device_id).first()
            if device is None or (expected_ip is not None and device.ip != expected_ip):
                raise Conflict("Device address changed during polling. Refresh and try again.")
            prev = DeviceSnmpRow.objects.select_for_update().filter(device_id=device.pk).first()
            if is_poll or expected_ip is not None or snapshot is not None:
                if poll_token is not None and (prev is None or prev.poll_token != poll_token or not prev.enabled):
                    raise Conflict("SNMP poll superseded or configuration changed")
                if prev and not prev.enabled:
                    return _to_device_entity(prev)
                if prev and prev.last_poll_at and prev.last_poll_at > cfg.last_poll_at:
                    raise Conflict("A newer poll is already available")
                if cfg.last_status == "FAILED":
                    # Use the locked row, not the state read before polling.
                    since = prev.failed_since if prev and prev.last_status == "FAILED" else None
                    defaults["failed_since"] = since or cfg.last_poll_at
                # Polls own measurements only. Settings and reboot acknowledgments may have
                # changed since the snapshot was read, including during a failed poll.
            elif reset_snapshot:
                # The address changed. Clear measurements but leave current settings alone.
                defaults["reboot_ack_at"] = None
            else:
                # A poll or acknowledgement may have committed since the settings were read.
                defaults = settings
                if not prev or any(getattr(prev, key) != value for key, value in settings.items()):
                    DeviceRow.objects.filter(pk=device.pk).update(live_generation=F("live_generation") + 1)
                    if prev:
                        _invalidate_ip_reads(DeviceSnmpRow.objects.filter(pk=prev.pk))
                if not cfg.enabled:
                    defaults.update(failed_since=None, psu_alert_open=False, slot_alert_open=False,
                                    cpu_alert_open=False, temp_alert_open=False)
            if snapshot is not None:
                # A master change may expose a different member's serial. It
                # is not a whole-device replacement for an established stack.
                known_stack = bool(prev and (prev.stack_inventory or {}).get("members")) and (
                    snapshot.stack_checked or not snapshot.sys_object_id
                )
                if prev and replaced(prev.serial_number, snapshot.serial_number) and not known_stack:
                    event = Replacement.objects.create(device=device, ip=device.ip, previous=prev.serial_number,
                                                       current=cfg.serial_number, detected_at=cfg.last_poll_at)
                    PortReading.objects.filter(device=device).delete()
                    DeviceRow.objects.filter(pk=device.pk).update(
                        last_status="", last_run=None, ports_polled_at=None, live_generation=F("live_generation") + 1)
                    transaction.on_commit(lambda: operations.dispatch_replacement(event.pk), robust=True)
                operations.update_ports(device.pk, device.ip, snapshot.interfaces, cfg.last_poll_at)
            row, _ = DeviceSnmpRow.objects.update_or_create(device_id=cfg.device_id, defaults=defaults)
            if snapshot is not None or is_poll or reset_snapshot or not row.enabled:
                inventory = snapshot.ip_inventory if snapshot is not None else None
                ip_report.replace_addresses(row.device_id, expected_ip or row.device.ip, inventory, row.last_poll_at)
            if not row.enabled and row.reboot_detected_at and (
                row.reboot_ack_at is None or row.reboot_ack_at < row.reboot_detected_at
            ):
                from django.utils import timezone
                row.reboot_ack_at = timezone.now()
                row.save(update_fields=["reboot_ack_at"])
            return _to_device_entity(row)

    def list_open_reboots(self, limit=10):
        qs = (
            DeviceSnmpRow.objects.select_related("device")
            .filter(enabled=True, reboot_detected_at__isnull=False)
            .exclude(device__in=operations.maintained())
            .filter(Q(reboot_ack_at__isnull=True) | Q(reboot_ack_at__lt=F("reboot_detected_at")))
            .order_by("-reboot_detected_at", "-device_id")
        )
        total = qs.count()
        rows = [
            {
                "device_id": r.device_id,
                "name": r.device.name or "",
                "ip": r.device.ip,
                "reboot_detected_at": r.reboot_detected_at,
                "reboot_prev_uptime_cs": r.reboot_prev_uptime_cs,
                "uptime_cs": r.uptime_cs,
            }
            for r in qs[:limit]
        ]
        return rows, total

    def list_open_health_alerts(self, limit=10, *, newest_first=False):
        qs = (
            DeviceSnmpRow.objects.select_related("device")
            .filter(enabled=True)
            .exclude(device__in=operations.maintained())
            .filter(Q(psu_alert_open=True) | Q(slot_alert_open=True) | Q(cpu_alert_open=True) | Q(temp_alert_open=True))
        )
        if newest_first:
            qs = qs.order_by(F("last_poll_at").desc(nulls_last=True), "-device_id")
        else:
            qs = qs.order_by("-psu_alert_open", "-slot_alert_open", "-temp_alert_open", F("cpu_percent").desc(nulls_last=True), "-last_poll_at")
        total = qs.count()
        rows = [
            {
                "device_id": r.device_id,
                "name": r.device.name or "",
                "ip": r.device.ip,
                "psu_total": r.psu_total,
                "psu_on": r.psu_on,
                "psu_down": max(0, r.psu_total - r.psu_on),
                "psu_detail": r.psu_detail,
                "slot_total": r.slot_total,
                "slot_on": r.slot_on,
                "slot_down": max(0, r.slot_total - r.slot_on),
                "slot_detail": r.slot_detail,
                "stack_status": ((r.stack_inventory or {}).get("status", "")
                                 if (r.stack_inventory or {}).get("members") else ""),
                "stack_source": ((r.stack_inventory or {}).get("table", "")
                                 if (r.stack_inventory or {}).get("members") else ""),
                "cpu_percent": r.cpu_percent,
                "temperature_c": r.temperature_c,
                "temperature_detail": r.temperature_detail,
                "psu_alert_open": r.psu_alert_open,
                "slot_alert_open": r.slot_alert_open,
                "cpu_alert_open": r.cpu_alert_open,
                "temp_alert_open": r.temp_alert_open,
                "last_status": r.last_status,
                "last_poll_at": r.last_poll_at,
            }
            for r in qs[:limit]
        ]
        return rows, total

    def unpolled_devices(self, page, size):
        # Devices using the default profile may have no SNMP row until their first poll.
        # Put the latest failures first so the dashboard preview identifies a failed device.
        devices = (
            DeviceRow.objects.filter(Q(snmp__isnull=True) | Q(snmp__enabled=True, snmp__last_status__in=("", "FAILED")))
            .annotate(poll_failed=Case(When(snmp__last_status="FAILED", then=True), default=False))
            .order_by("-poll_failed", F("snmp__last_poll_at").desc(nulls_last=True), "name", "ip", "id")
            .values("id", "name", "ip", "poll_failed")
        )
        pager = Paginator(devices, size)
        current = pager.get_page(page)
        return {"rows": list(current), "total": pager.count, "page": current.number,
                "pages": pager.num_pages, "size": size}

    def fleet_summary(self, limit=5):
        qs = DeviceSnmpRow.objects.filter(enabled=True).exclude(last_status="")
        # Failed polls retain the last known details on each device, but those measurements
        # are not current fleet readings. Keep failed-poll counts and open alerts separately.
        current = Q(last_status="OK")
        agg = qs.aggregate(
            polled=Count("id"),
            ok=Count("id", filter=current),
            failed=Count("id", filter=Q(last_status="FAILED")),
            psu_total=Sum("psu_total", filter=current),
            psu_on=Sum("psu_on", filter=current),
            ports_total=Sum("port_count", filter=current),
            ports_other=Sum("ports_other", filter=current),
            ports_up=Sum("ports_up", filter=current),
            psu_alert_devices=Count("id", filter=current & Q(psu_alert_open=True)),
            cpu_alert_devices=Count("id", filter=current & Q(cpu_alert_open=True)),
            temp_alert_devices=Count("id", filter=current & Q(temp_alert_open=True)),
            max_temp_c=Max("temperature_c", filter=current),
            max_cpu_percent=Max("cpu_percent", filter=current),
        )
        psu_total = int(agg["psu_total"] or 0)
        psu_on = int(agg["psu_on"] or 0)
        ports_total = int(agg["ports_total"] or 0)
        ports_other = int(agg["ports_other"] or 0)
        ports_up = int(agg["ports_up"] or 0)

        hottest = [
            {
                "device_id": r.device_id,
                "name": r.device.name or "",
                "ip": r.device.ip,
                "model_name": r.model_name,
                "temperature_c": r.temperature_c,
                "temp_alert_open": r.temp_alert_open,
            }
            for r in DeviceSnmpRow.objects.select_related("device")
            .filter(enabled=True, last_status="OK", temperature_c__isnull=False)
            .order_by("-temperature_c", "device_id")[:limit]
        ]
        busiest = [
            {
                "device_id": r.device_id,
                "name": r.device.name or "",
                "ip": r.device.ip,
                "model_name": r.model_name,
                "cpu_percent": r.cpu_percent,
                "cpu_alert_open": r.cpu_alert_open,
                "psu_total": r.psu_total,
                "psu_on": r.psu_on,
                "psu_alert_open": r.psu_alert_open,
            }
            for r in DeviceSnmpRow.objects.select_related("device")
            .filter(enabled=True, last_status="OK")
            .filter(Q(cpu_percent__isnull=False) | Q(psu_total__gt=0))
            .order_by("-psu_alert_open", "-cpu_alert_open", F("cpu_percent").desc(nulls_last=True), "device_id")[:limit]
        ]
        return {
            "polled": int(agg["polled"] or 0),
            "ok": int(agg["ok"] or 0),
            "failed": int(agg["failed"] or 0),
            "psu_total": psu_total,
            "psu_on": psu_on,
            "psu_down": max(0, psu_total - psu_on),
            "ports_total": ports_total,
            "ports_up": ports_up,
            "ports_other": ports_other,
            "ports_down": max(0, ports_total - ports_up - ports_other),
            "psu_alert_devices": int(agg["psu_alert_devices"] or 0),
            "cpu_alert_devices": int(agg["cpu_alert_devices"] or 0),
            "temp_alert_devices": int(agg["temp_alert_devices"] or 0),
            "max_temp_c": agg["max_temp_c"],
            "max_cpu_percent": agg["max_cpu_percent"],
            "hottest": hottest,
            "busiest": busiest,
        }

    def acknowledge_reboot(self, device_id, ack_at):
        updated = (
            DeviceSnmpRow.objects.filter(device_id=device_id, reboot_detected_at__isnull=False)
            .filter(Q(reboot_ack_at__isnull=True) | Q(reboot_ack_at__lt=F("reboot_detected_at")))
            .update(reboot_ack_at=ack_at)
        )
        return updated > 0

    def acknowledge_all_reboots(self, ack_at):
        return (
            DeviceSnmpRow.objects.filter(enabled=True, reboot_detected_at__isnull=False)
            .filter(Q(reboot_ack_at__isnull=True) | Q(reboot_ack_at__lt=F("reboot_detected_at")))
            .update(reboot_ack_at=ack_at)
        )

    def reevaluate_cpu_alerts(self, threshold: int) -> int:
        base = DeviceSnmpRow.objects.filter(enabled=True, cpu_percent__isnull=False)
        opened = base.filter(cpu_percent__gte=threshold, cpu_alert_open=False).update(cpu_alert_open=True)
        cleared = base.filter(cpu_percent__lt=threshold, cpu_alert_open=True).update(cpu_alert_open=False)
        return opened + cleared


class DjangoRackSyncAdapter:
    """Propagates SNMP chassis hardware facts onto mounted RackItem rows linked to a device."""

    def sync_device_hardware(self, device_id, model_name, serial_number, port_count):
        updates = {}
        if model_name:
            updates["model_name"] = str(model_name)[:120]
        if serial_number:
            updates["serial_number"] = str(serial_number)[:80]
        if port_count and int(port_count) > 0:
            updates["port_count"] = max(1, min(MAX_ITEM_PORTS, int(port_count)))
        if not updates:
            return 0
        return RackItem.objects.filter(device_id=device_id).update(**updates)
