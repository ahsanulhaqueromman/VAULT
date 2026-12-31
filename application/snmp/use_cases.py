"""SNMPv2c & SNMPv3 use cases: credential profiles, inventory/uptime polling, live interfaces and rack sync."""
from datetime import timedelta
import threading
import hashlib
import secrets
import time

from domain.devices.rules import PAGE_SIZES
from domain.shared.errors import Conflict, NotFound, OperationFailed, ValidationError
from domain.snmp import mib, rules
from domain.snmp.ip_query import parse_address_query
from domain.snmp.live_pages import physical_counts, query_interfaces, validate_query
from domain.snmp.entities import DeviceSnmp, SnmpProfile, SnmpTarget

LIVE_CACHE_TTL_S = 30
LIVE_REFRESH_COOLDOWN_S = 10
LIVE_CACHE_MAX_ENTRIES = 512
LIVE_PAGE_TTL_S = 600
LIVE_PAGE_MAX_ENTRIES = 32
LIVE_PAGE_MAX_ROWS = 100_000
NEIGHBOR_PAGE_SIZE = 25
_LIVE_GLOBAL_SEM = threading.Semaphore(6)


def _keep_polling_settings(cfg: DeviceSnmp) -> DeviceSnmp:
    return DeviceSnmp(
        device_id=cfg.device_id,
        enabled=cfg.enabled,
        profile_id=cfg.profile_id,
        profile_name=cfg.profile_name,
        profile_version=cfg.profile_version,
        community_override=cfg.community_override,
        port_override=cfg.port_override,
        version_override=cfg.version_override,
        sec_level_override=cfg.sec_level_override,
        username_override=cfg.username_override,
        auth_protocol_override=cfg.auth_protocol_override,
        auth_password_override=cfg.auth_password_override,
        priv_protocol_override=cfg.priv_protocol_override,
        priv_password_override=cfg.priv_password_override,
        context_override=cfg.context_override,
    )


class SnmpUseCases:
    def __init__(self, repo, devices, client, box, clock, cache=None, rack_sync=None, settings_store=None):
        self.repo = repo
        self.devices = devices
        self.client = client
        self.box = box
        self.clock = clock
        self.cache = cache
        self.rack_sync = rack_sync
        self.settings_store = settings_store
        self._live_lock = threading.Lock()
        self._live_cache = {}
        self._live_inflight = {}
        self._live_pages = {}
        self._live_epoch = 0

    # ---------- SNMPv2c / SNMPv3 profiles ----------
    def list_profiles(self):
        return self.repo.list_profiles()

    def create_profile(self, data):
        clean = rules.validate_profile(data, is_create=True)
        if self.repo.profile_name_in_use(clean["name"]):
            raise Conflict(f"SNMP profile '{clean['name']}' already exists", field="name")
        is_v3 = clean["version"] == rules.SNMP_VERSION_V3
        sec = clean["sec_level"]
        comm_enc = self.box.encrypt(clean["community"]) if (not is_v3 and clean["community"]) else ""
        auth_enc = (
            self.box.encrypt(clean["auth_password"])
            if (is_v3 and sec in (rules.SEC_AUTH_NOPRIV, rules.SEC_AUTH_PRIV) and clean["auth_password"])
            else ""
        )
        priv_enc = (
            self.box.encrypt(clean["priv_password"])
            if (is_v3 and sec == rules.SEC_AUTH_PRIV and clean["priv_password"])
            else ""
        )
        profile = SnmpProfile(
            id=None,
            name=clean["name"],
            community=comm_enc,
            port=clean["port"],
            timeout_s=clean["timeout_s"],
            retries=clean["retries"],
            is_default=clean["is_default"],
            notes=clean["notes"],
            created_at=self.clock(),
            version=clean["version"],
            sec_level=sec,
            username=clean["username"] if is_v3 else "",
            auth_protocol=clean["auth_protocol"],
            auth_password=auth_enc,
            priv_protocol=clean["priv_protocol"],
            priv_password=priv_enc,
            context_name=clean["context_name"] if is_v3 else "",
        )
        result = self.repo.save_profile(profile)
        self._invalidate_live_profiles()
        return result

    def update_profile(self, profile_id, data):
        existing = self.repo.get_profile(profile_id)
        if existing is None:
            raise NotFound("SNMP profile not found")
        clean = rules.validate_profile(data, is_create=False, existing=existing)
        if self.repo.profile_name_in_use(clean["name"], exclude_id=profile_id):
            raise Conflict(f"SNMP profile '{clean['name']}' already exists", field="name")
        is_v3 = clean["version"] == rules.SNMP_VERSION_V3
        sec = clean["sec_level"]
        if is_v3:
            community = ""
            need_auth = sec in (rules.SEC_AUTH_NOPRIV, rules.SEC_AUTH_PRIV)
            need_priv = sec == rules.SEC_AUTH_PRIV
            auth_password = (
                (self.box.encrypt(clean["auth_password"]) if clean["auth_password"] is not None else existing.auth_password)
                if need_auth
                else ""
            )
            priv_password = (
                (self.box.encrypt(clean["priv_password"]) if clean["priv_password"] is not None else existing.priv_password)
                if need_priv
                else ""
            )
        else:
            community = self.box.encrypt(clean["community"]) if clean["community"] is not None else existing.community
            auth_password = ""
            priv_password = ""

        updated = SnmpProfile(
            id=existing.id,
            name=clean["name"],
            community=community,
            port=clean["port"],
            timeout_s=clean["timeout_s"],
            retries=clean["retries"],
            is_default=clean["is_default"],
            notes=clean["notes"],
            created_at=existing.created_at,
            device_count=existing.device_count,
            version=clean["version"],
            sec_level=sec,
            username=clean["username"] if is_v3 else "",
            auth_protocol=clean["auth_protocol"],
            auth_password=auth_password,
            priv_protocol=clean["priv_protocol"],
            priv_password=priv_password,
            context_name=clean["context_name"] if is_v3 else "",
        )
        result = self.repo.save_profile(updated)
        self._invalidate_live_profiles()
        return result

    def delete_profile(self, profile_id):
        existing = self.repo.get_profile(profile_id)
        if existing is None:
            raise NotFound("SNMP profile not found")
        self.repo.delete_profile(profile_id)
        self._invalidate_live_profiles()
        return existing

    # ---------- per-device SNMP configuration ----------
    def get_device_snmp(self, device_id):
        self.devices.get_device(device_id)
        cfg = self.repo.get_device_snmp(device_id)
        return cfg if cfg is not None else DeviceSnmp(device_id=device_id)

    def default_profile(self):
        return self.repo.get_default_profile()

    @staticmethod
    def _clear_cred_overrides(cfg: DeviceSnmp):
        cfg.version_override = ""
        cfg.community_override = ""
        cfg.sec_level_override = ""
        cfg.username_override = ""
        cfg.auth_protocol_override = ""
        cfg.auth_password_override = ""
        cfg.priv_protocol_override = ""
        cfg.priv_password_override = ""
        cfg.context_override = ""

    def update_device_snmp(self, device_id, data):
        self.devices.get_device(device_id)
        cfg = self.repo.get_device_snmp(device_id) or DeviceSnmp(device_id=device_id)
        clean = rules.validate_device_snmp(data, existing=cfg)
        profile_name = ""
        profile_version = ""
        if clean["profile_id"] is not None:
            prof = self.repo.get_profile(clean["profile_id"])
            if prof is None:
                raise ValidationError("Selected SNMP profile no longer exists", field="profile_id")
            profile_name = prof.name
            profile_version = prof.version

        cfg.enabled = clean["enabled"]
        cfg.profile_id = clean["profile_id"]
        cfg.profile_name = profile_name
        cfg.profile_version = profile_version

        if clean["clear_override"]:
            self._clear_cred_overrides(cfg)
            cfg.port_override = None
        else:
            if "port_override" in (data or {}):
                cfg.port_override = clean["port_override"]
            if clean["clear_cred_override"] or not clean["version_override"]:
                if clean["clear_cred_override"]:
                    self._clear_cred_overrides(cfg)
            elif clean["version_override"] == rules.SNMP_VERSION_V2C:
                prev_comm = cfg.community_override
                self._clear_cred_overrides(cfg)
                cfg.version_override = rules.SNMP_VERSION_V2C
                cfg.community_override = (
                    self.box.encrypt(clean["community_override"])
                    if clean["community_override"] is not None
                    else prev_comm
                )
            elif clean["version_override"] == rules.SNMP_VERSION_V3:
                prev_auth = cfg.auth_password_override
                prev_priv = cfg.priv_password_override
                sec = clean["sec_level_override"]
                need_auth = sec in (rules.SEC_AUTH_NOPRIV, rules.SEC_AUTH_PRIV)
                need_priv = sec == rules.SEC_AUTH_PRIV
                cfg.community_override = ""
                cfg.version_override = rules.SNMP_VERSION_V3
                cfg.sec_level_override = sec
                cfg.username_override = clean["username_override"]
                cfg.auth_protocol_override = clean["auth_protocol_override"]
                cfg.priv_protocol_override = clean["priv_protocol_override"]
                cfg.context_override = clean["context_override"]
                cfg.auth_password_override = (
                    (
                        self.box.encrypt(clean["auth_password_override"])
                        if clean["auth_password_override"] is not None
                        else prev_auth
                    )
                    if need_auth
                    else ""
                )
                cfg.priv_password_override = (
                    (
                        self.box.encrypt(clean["priv_password_override"])
                        if clean["priv_password_override"] is not None
                        else prev_priv
                    )
                    if need_priv
                    else ""
                )

        if not cfg.enabled:
            cfg.psu_alert_open = False
            cfg.slot_alert_open = False
            cfg.cpu_alert_open = False
            cfg.temp_alert_open = False
            if cfg.reboot_open:
                cfg.reboot_ack_at = self.clock()
        self._invalidate_live(device_id)
        return self.repo.save_device_snmp(cfg)

    def validate_profile_id(self, profile_id):
        """Validate an optional SNMP profile ID before creating/updating a device."""
        if profile_id in (None, "", 0, "0"):
            return None
        try:
            pid = int(profile_id)
        except (TypeError, ValueError):
            raise ValidationError("Selected SNMP profile is invalid", field="snmp_profile_id")
        if pid <= 0:
            raise ValidationError("Selected SNMP profile is invalid", field="snmp_profile_id")
        prof = self.repo.get_profile(pid)
        if prof is None:
            raise ValidationError("Selected SNMP profile no longer exists", field="snmp_profile_id")
        return prof

    def reevaluate_cpu_alerts(self) -> int:
        fn = getattr(self.repo, "reevaluate_cpu_alerts", None)
        if fn is None:
            return 0
        return fn(self.cpu_threshold())

    def reset_device_snapshot(self, device_id):
        """Keep only the operator's polling settings when the address changes."""
        self._invalidate_live(device_id)
        cfg = self.repo.get_device_snmp(device_id)
        if cfg is None:
            return None
        return self.repo.save_device_snmp(_keep_polling_settings(cfg), reset_snapshot=True)

    def assign_device_profile(self, device_id, profile_id):
        """Lightweight hook for Device Add/Edit/Import forms. Empty profile_id leaves default inheritance."""
        if profile_id in (None, "", 0, "0"):
            existing = self.repo.get_device_snmp(device_id)
            if existing is not None and existing.profile_id is not None:
                self._invalidate_live(device_id)
                existing.profile_id = None
                existing.profile_name = ""
                existing.profile_version = ""
                self.repo.save_device_snmp(existing)
            return None
        try:
            pid = int(profile_id)
        except (TypeError, ValueError):
            raise ValidationError("Selected SNMP profile is invalid", field="snmp_profile_id")
        prof = self.repo.get_profile(pid)
        if prof is None:
            raise ValidationError("Selected SNMP profile no longer exists", field="snmp_profile_id")
        cfg = self.repo.get_device_snmp(device_id) or DeviceSnmp(device_id=device_id)
        if cfg.profile_id != prof.id:
            self._invalidate_live(device_id)
        cfg.profile_id = prof.id
        cfg.profile_name = prof.name
        cfg.profile_version = prof.version
        return self.repo.save_device_snmp(cfg)

    # ---------- target resolution ----------
    def _decrypt_secret(self, enc_val: str, label: str) -> str:
        if not enc_val:
            return ""
        try:
            return self.box.decrypt(enc_val)
        except Exception as exc:
            raise OperationFailed(f"Saved SNMP {label} could not be decrypted") from exc

    def _resolve_target(self, device, cfg, profile, default_profile):
        if cfg is not None and not cfg.enabled:
            return None
        effective_profile = profile if (cfg is not None and cfg.profile_id and profile is not None) else default_profile
        port = (
            cfg.port_override
            if (cfg is not None and cfg.port_override)
            else (effective_profile.port if effective_profile else 161)
        )
        timeout_s = effective_profile.timeout_s if effective_profile else 3
        retries = effective_profile.retries if effective_profile else 1

        stack_hint = bool(cfg and (mib.is_huawei_s5735(cfg.model_name) or cfg.stack_inventory.get("members")))
        # A singleton discovery is not a learned stack. Keep discovery open
        # until members are learned, then pin that table for loss detection.
        stack_table = (cfg.stack_inventory.get("table", "")
                       if cfg and cfg.stack_inventory.get("members") else "")
        ov_ver = cfg.effective_override_version if cfg is not None else ""
        if ov_ver == rules.SNMP_VERSION_V2C:
            plain_comm = self._decrypt_secret(cfg.community_override, "community")
            if not plain_comm:
                return None
            return SnmpTarget(
                ip=device.ip, port=port, community=plain_comm, timeout_s=timeout_s, retries=retries, version="v2c",
                stack_hint=stack_hint, stack_table=stack_table
            )
        if ov_ver == rules.SNMP_VERSION_V3:
            username = (cfg.username_override or "").strip()
            if not username:
                return None
            sec = cfg.sec_level_override or rules.SEC_AUTH_PRIV
            auth_pw = ""
            priv_pw = ""
            if sec in (rules.SEC_AUTH_NOPRIV, rules.SEC_AUTH_PRIV):
                auth_pw = self._decrypt_secret(cfg.auth_password_override, "v3 auth password")
                if not auth_pw:
                    return None
            if sec == rules.SEC_AUTH_PRIV:
                priv_pw = self._decrypt_secret(cfg.priv_password_override, "v3 privacy password")
                if not priv_pw:
                    return None
            return SnmpTarget(
                ip=device.ip,
                port=port,
                community="",
                timeout_s=timeout_s,
                retries=retries,
                version="v3",
                sec_level=sec,
                username=username,
                auth_protocol=cfg.auth_protocol_override or "SHA-256",
                auth_password=auth_pw,
                priv_protocol=cfg.priv_protocol_override or "AES",
                priv_password=priv_pw,
                context_name=cfg.context_override or "",
                stack_hint=stack_hint, stack_table=stack_table,
            )

        if effective_profile is None:
            return None

        if effective_profile.version == rules.SNMP_VERSION_V3:
            username = (effective_profile.username or "").strip()
            if not username:
                return None
            sec = effective_profile.sec_level or rules.SEC_AUTH_PRIV
            auth_pw = ""
            priv_pw = ""
            if sec in (rules.SEC_AUTH_NOPRIV, rules.SEC_AUTH_PRIV):
                auth_pw = self._decrypt_secret(effective_profile.auth_password, "v3 auth password")
                if not auth_pw:
                    return None
            if sec == rules.SEC_AUTH_PRIV:
                priv_pw = self._decrypt_secret(effective_profile.priv_password, "v3 privacy password")
                if not priv_pw:
                    return None
            return SnmpTarget(
                ip=device.ip,
                port=port,
                community="",
                timeout_s=timeout_s,
                retries=retries,
                version="v3",
                sec_level=sec,
                username=username,
                auth_protocol=effective_profile.auth_protocol or "SHA-256",
                auth_password=auth_pw,
                priv_protocol=effective_profile.priv_protocol or "AES",
                priv_password=priv_pw,
                context_name=effective_profile.context_name or "",
                stack_hint=stack_hint, stack_table=stack_table,
            )

        plain_community = self._decrypt_secret(effective_profile.community, "community")
        if not plain_community:
            return None
        return SnmpTarget(
            ip=device.ip,
            port=port,
            community=plain_community,
            timeout_s=timeout_s,
            retries=retries,
            version="v2c",
            stack_hint=stack_hint, stack_table=stack_table,
        )

    def _target_for_device(self, device):
        cfg = self.repo.get_device_snmp(device.id)
        profile = self.repo.get_profile(cfg.profile_id) if (cfg and cfg.profile_id) else None
        default_profile = self.repo.get_default_profile()
        return cfg, self._resolve_target(device, cfg, profile, default_profile)

    # ---------- polling & reboot detection ----------
    def prepare_poll(self, device_id):
        """Register a latest-start attempt before resolving target or doing I/O."""
        device = self.devices.get_device(device_id)
        cfg = self.repo.get_device_snmp(device_id)
        if cfg is not None and not cfg.enabled:
            raise ValidationError("SNMP polling is disabled on this device")
        token = self.repo.begin_poll(device_id, device.ip)
        cfg, target = self._target_for_device(device)
        if cfg is not None and not cfg.enabled:
            raise ValidationError("SNMP polling is disabled on this device")
        if target is None:
            raise ValidationError(
                "Configure an SNMP profile (or set a default profile / device credential override) first"
            )
        return cfg, target, token

    def poll_device(self, device_id):
        _, target, token = self.prepare_poll(device_id)
        try:
            snapshot = self.client.poll_inventory(target)
        except Exception as exc:
            return self.record_poll_result(device_id, error=str(exc), expected_ip=target.ip, poll_token=token)
        return self.record_poll_result(device_id, snapshot=snapshot, expected_ip=target.ip, poll_token=token)

    def due_targets(self, device_ids=None):
        """[(device_id, SnmpTarget)] for all enabled devices with valid SNMPv2c/v3 credentials."""
        devices = self.devices.devices_by_id() if device_ids is None else self.devices.devices_with_pks(device_ids)
        cfgs = self.repo.list_device_snmp(device_ids)
        profiles = {p.id: p for p in self.repo.list_profiles()}
        default_profile = next((p for p in profiles.values() if p.is_default), None)
        targets = []
        for dev in devices:
            cfg = cfgs.get(dev.id)
            prof = profiles.get(cfg.profile_id) if (cfg and cfg.profile_id) else None
            try:
                target = self._resolve_target(dev, cfg, prof, default_profile)
            except OperationFailed:
                continue
            if target is not None:
                targets.append((dev.id, target))
        return targets

    def record_poll_result(self, device_id, snapshot=None, error="", *, expected_ip=None, poll_token=None):
        now = self.clock()
        cfg = self.repo.get_device_snmp(device_id) or DeviceSnmp(device_id=device_id)
        replacement = False
        if snapshot is not None:
            known_stack = bool(cfg.stack_inventory.get("members")) and (
                snapshot.stack_checked or not snapshot.sys_object_id
            )
            if rules.replaced(cfg.serial_number, snapshot.serial_number) and not known_stack:
                replacement = True
                cfg = _keep_polling_settings(cfg)
            elapsed = (now - cfg.last_poll_at).total_seconds() if cfg.last_poll_at else None
            if rules.detect_reboot(cfg.uptime_cs, snapshot.uptime_cs, elapsed_seconds=elapsed):
                cfg.reboot_detected_at = now
                cfg.reboot_prev_uptime_cs = cfg.uptime_cs
            if snapshot.sys_name:
                cfg.sys_name = snapshot.sys_name
            if snapshot.sys_descr:
                cfg.sys_descr = snapshot.sys_descr
            if snapshot.sys_object_id:
                cfg.sys_object_id = snapshot.sys_object_id
            if snapshot.sys_location:
                cfg.sys_location = snapshot.sys_location
            if snapshot.sys_contact:
                cfg.sys_contact = snapshot.sys_contact
            if snapshot.model_name:
                cfg.model_name = snapshot.model_name
            if rules.usable_serial(snapshot.serial_number):
                cfg.serial_number = rules.usable_serial(snapshot.serial_number)
            if snapshot.os_version:
                cfg.os_version = snapshot.os_version
            if snapshot.uptime_cs is not None:
                cfg.uptime_cs = snapshot.uptime_cs
            if snapshot.port_count > 0 or cfg.port_count == 0:
                cfg.port_count = snapshot.port_count
                cfg.ports_up = snapshot.ports_up
                cfg.ports_other = snapshot.ports_other
            # Inventory-only results carry labels, never an inferred ON or DOWN.
            # Do not announce recovery from a real PSU fault on a transient walk miss,
            # EXCEPT when cached psu_detail contains obsolete non-PSU consumers (optics, line cards, RSPs).
            if (
                snapshot.psu_total > 0
                or mib.has_non_psu_detail(cfg.psu_detail)
                or (not cfg.psu_alert_open and (snapshot.fru_inventory_read or snapshot.psu_detail))
            ):
                cfg.psu_total = snapshot.psu_total
                cfg.psu_on = snapshot.psu_on
                cfg.psu_detail = snapshot.psu_detail
            if snapshot.stack_checked:
                cfg.stack_inventory = rules.update_stack_inventory(
                    cfg.stack_inventory, snapshot.stack_members, snapshot.stack_table
                )
            elif cfg.stack_inventory.get("members"):
                # A known stack that no longer returns a usable stack table is
                # unavailable; don't replace its state with unrelated board rows.
                cfg.stack_inventory = rules.update_stack_inventory(cfg.stack_inventory, None, "")
            if cfg.stack_inventory.get("members"):
                cfg.slot_total, cfg.slot_on, cfg.slot_detail = rules.stack_slot_result(cfg.stack_inventory)
            elif snapshot.slot_total > 0 or cfg.slot_total == 0 or (snapshot.slot_detail and not cfg.slot_alert_open):
                cfg.slot_total = snapshot.slot_total
                cfg.slot_on = snapshot.slot_on
                cfg.slot_detail = snapshot.slot_detail
            # Missing telemetry is neither a current reading nor proof of recovery.
            cfg.cpu_percent = snapshot.cpu_percent
            cfg.temperature_c = snapshot.temperature_c
            cfg.temperature_detail = snapshot.temperature_detail if snapshot.temperature_c is not None else ""
            if snapshot.temperature_c is not None:
                cfg.temp_alert_open = rules.evaluate_temp_alert(
                    cfg.temperature_c, sensor_alert=snapshot.temp_alert
                )
            cfg.psu_alert_open, cpu_alert = rules.evaluate_health(
                cfg.psu_total, cfg.psu_on, cfg.cpu_percent, self.cpu_threshold()
            )
            if cfg.cpu_percent is not None:
                cfg.cpu_alert_open = cpu_alert
            cfg.slot_alert_open = rules.evaluate_slot_alert(cfg.slot_total, cfg.slot_on)
            cfg.last_poll_at = now
            cfg.last_status = "OK"
            cfg.last_error = ""
        else:
            if cfg.stack_inventory.get("members"):
                cfg.stack_inventory = rules.update_stack_inventory(cfg.stack_inventory, None, "")
            cfg.last_poll_at = now
            cfg.last_status = "FAILED"
            cfg.last_error = str(error or "SNMP poll failed")[:255]
        saved = self.repo.save_device_snmp(cfg, expected_ip=expected_ip, snapshot=snapshot, is_poll=True,
                                          poll_token=poll_token)
        if replacement:
            self._invalidate_live(device_id)
        return saved

    # ---------- on-demand live interface status & optical power ----------
    def _invalidate_live(self, device_id):
        with self._live_lock:
            self._live_cache.pop(device_id, None)
            self._live_epoch += 1
            self._live_pages = {key:entry for key,entry in self._live_pages.items() if entry["device_id"] != device_id}

    def _invalidate_live_profiles(self):
        with self._live_lock:
            self._live_epoch += 1
            self._live_pages.clear()
            self._live_cache.clear()

    def _page_scope(self, device):
        # Private internal digest over current credential configuration, not
        # operational counters or decrypted credentials. Never returned/logged.
        cfg = self.repo.get_device_snmp(device.id)
        if cfg is not None and not cfg.enabled:
            raise Conflict("SNMP configuration changed; refresh live inventory")
        prof = self.repo.get_profile(cfg.profile_id) if cfg is not None and cfg.profile_id else None
        default = self.repo.get_default_profile()
        cfg_fields = ("enabled","profile_id","community_override","port_override","version_override","sec_level_override",
                      "username_override","auth_protocol_override","auth_password_override","priv_protocol_override",
                      "priv_password_override","context_override")
        prof_fields = ("id","community","port","timeout_s","retries","version","sec_level","username","auth_protocol",
                       "auth_password","priv_protocol","priv_password","context_name")
        values = lambda obj, fields: tuple(getattr(obj, f, None) for f in fields)
        return hashlib.sha256(repr((device.ip, values(cfg,cfg_fields),values(prof,prof_fields),
                                    values(default,prof_fields))).encode()).hexdigest()

    def live_device_page(self, device_id, *, owner_id, snapshot=None, fresh=False, prefer_cached=False, page=1, size=10,
                         filter_key="all", query="", sort="", direction="asc", neighbor_page=1):
        page,size,filter_key,query,sort,direction = validate_query(page,size,filter_key,query,sort,direction)
        try:
            neighbor_page = int(neighbor_page)
        except (ValueError, TypeError):
            raise ValidationError("Invalid neighbor page")
        if neighbor_page < 1 or (snapshot is None and neighbor_page != 1):
            raise ValidationError("Invalid neighbor page")
        device = self.devices.get_device(device_id)
        scope = self._page_scope(device)
        # Auto-opening the browser may reuse a still-valid full snapshot that
        # already belongs to this operator. Its original token and expiry are
        # unchanged; no device polling or extra snapshot allocation occurs.
        if snapshot is None and prefer_cached and not fresh and page == 1:
            now = time.monotonic()
            with self._live_lock:
                eligible = [(key, entry) for key,entry in self._live_pages.items()
                            if entry["owner_id"] == owner_id and entry["device_id"] == device_id
                            and entry["scope"] == scope and now-entry["ts"] < LIVE_PAGE_TTL_S]
                if eligible:
                    key, entry = max(eligible,key=lambda pair:pair[1]["ts"])
                    newest = self._live_cache.get(device_id)
                    # Do not prefer older page data over a newer, valid process cache.
                    if not (newest and newest.get("scope")==scope and now-newest["ts"] < LIVE_CACHE_TTL_S
                            and newest["data"]["polled_at"] > entry["data"]["polled_at"]):
                        snapshot = key
        if snapshot is not None:
            if fresh:
                raise ValidationError("Refresh requires a new SNMP snapshot")
            now = time.monotonic()
            with self._live_lock:
                entry = self._live_pages.get(snapshot)
                if (entry is None or entry["owner_id"] != owner_id or entry["device_id"] != device_id
                        or entry["scope"] != scope or now-entry["ts"] >= LIVE_PAGE_TTL_S):
                    raise Conflict("SNMP snapshot expired or unavailable; click Refresh live")
            # This branch never calls live_device or the SNMP client.
            data = entry["data"]
            cached = True
        else:
            if page != 1:
                raise ValidationError("Start a new SNMP snapshot from page 1")
            with self._live_lock:
                epoch = self._live_epoch
                old = self._live_cache.get(device_id)
                if old and old.get("scope") != scope:
                    self._live_cache.pop(device_id,None)
            result = self.live_device(device_id, fresh=fresh)
            if self._page_scope(self.devices.get_device(device_id)) != scope:
                raise Conflict("SNMP configuration changed; click Refresh live")
            data = {"interfaces":tuple(result["interfaces"]), "neighbors":tuple(result["neighbors"]),
                    "polled_at":result["polled_at"],
                    "port_count":result["port_count"],"ports_up":result["ports_up"]}
            count = len(data["interfaces"]) + len(data["neighbors"])
            if count > LIVE_PAGE_MAX_ROWS:
                raise Conflict("SNMP snapshot exceeds the server snapshot budget")
            cached = bool(result.get("cached"))
            now = time.monotonic()
            snapshot = secrets.token_urlsafe(24)
            with self._live_lock:
                if self._live_epoch != epoch:
                    raise Conflict("SNMP configuration changed; click Refresh live")
                self._live_pages = {key:value for key,value in self._live_pages.items() if now-value["ts"] < LIVE_PAGE_TTL_S}
                while self._live_pages and (len(self._live_pages) >= LIVE_PAGE_MAX_ENTRIES or
                       sum(v["count"] for v in self._live_pages.values())+count > LIVE_PAGE_MAX_ROWS):
                    self._live_pages.pop(min(self._live_pages,key=lambda key:self._live_pages[key]["ts"]))
                self._live_pages[snapshot] = {"owner_id":owner_id,"device_id":device_id,"scope":scope,"ts":now,
                                              "count":count,"data":data}
        queried = query_interfaces(data["interfaces"],page=page,size=size,filter_key=filter_key,
                                   query=query,sort=sort,direction=direction,window=self.repo.live_port_window)
        total = len(data["neighbors"])
        pages = max(1, (total + NEIGHBOR_PAGE_SIZE - 1) // NEIGHBOR_PAGE_SIZE)
        neighbor_page = min(neighbor_page, pages)
        start = (neighbor_page - 1) * NEIGHBOR_PAGE_SIZE
        return {**queried,"snapshot":snapshot,"polled_at":data["polled_at"],"cached":cached,
                "neighbors":data["neighbors"][start:start + NEIGHBOR_PAGE_SIZE],
                "neighbor_total":total, "neighbor_pages":pages, "neighbor_page":neighbor_page,
                "port_count":data["port_count"],"ports_up":data["ports_up"]}

    def _lock_for_live(self, device_id):
        with self._live_lock:
            lock = self._live_inflight.get(device_id)
            if lock is None:
                if len(self._live_inflight) > LIVE_CACHE_MAX_ENTRIES * 2:
                    self._live_inflight = {k: v for k, v in self._live_inflight.items() if v.locked()}
                lock = threading.Lock()
                self._live_inflight[device_id] = lock
            return lock

    def _cached_live(self, device, fresh):
        now_mono = time.monotonic()
        with self._live_lock:
            entry = self._live_cache.get(device.id)
            if not entry or entry["ip"] != device.ip:
                return None
            if not fresh and (now_mono - entry["ts"]) < LIVE_CACHE_TTL_S:
                return {**entry["data"], "cached": True}
            if fresh and entry.get("fresh_ts") and (now_mono - entry["fresh_ts"]) < LIVE_REFRESH_COOLDOWN_S:
                return {**entry["data"], "cached": True}

    def live_device(self, device_id, fresh=False):
        device = self.devices.get_device(device_id)
        cached = self._cached_live(device, fresh)
        if cached:
            return cached
        with self._lock_for_live(device_id):
            cached = self._cached_live(device, fresh)
            if cached:
                return cached

            cfg, target = self._target_for_device(device)
            if cfg is not None and not cfg.enabled:
                raise ValidationError("SNMP polling is disabled on this device")
            if target is None:
                raise ValidationError(
                    "Configure an SNMP profile (or set a default profile / device credential override) first"
                )
            scope = self._page_scope(device)
            if not _LIVE_GLOBAL_SEM.acquire(timeout=2):
                raise OperationFailed("Too many live SNMP requests running right now; try again in a few seconds")
            try:
                interfaces, neighbors = self.client.poll_live(target)
            finally:
                _LIVE_GLOBAL_SEM.release()
            polled_at = self.clock()

            port_count, ports_up, ports_other = physical_counts(interfaces)
            counts = (port_count, ports_up, ports_other) if fresh and cfg is not None and port_count > 0 else None
            self.repo.save_live_ports(device_id, target.ip, interfaces, polled_at, counts)

            data = {
                "interfaces": interfaces,
                "neighbors": neighbors,
                "polled_at": polled_at,
                "port_count": port_count,
                "ports_up": ports_up,
                "ports_down": port_count - ports_up - ports_other,
                "ports_other": ports_other,
            }
            now_store = time.monotonic()
            with self._live_lock:
                expired = [k for k, v in self._live_cache.items() if (now_store - v["ts"]) >= LIVE_CACHE_TTL_S]
                for k in expired:
                    self._live_cache.pop(k, None)
                while len(self._live_cache) >= LIVE_CACHE_MAX_ENTRIES and device_id not in self._live_cache:
                    oldest_key = min(self._live_cache, key=lambda k: self._live_cache[k]["ts"])
                    self._live_cache.pop(oldest_key, None)
                self._live_cache[device_id] = {
                    "ip": target.ip,
                    "scope": scope,
                    "ts": now_store,
                    "fresh_ts": now_store if fresh else None,
                    "data": data,
                }
            return {**data, "cached": False}

    # ---------- Rack Diagram sync & summaries ----------
    def sync_device_to_rack(self, device_id):
        self.devices.get_device(device_id)
        cfg = self.repo.get_device_snmp(device_id)
        if cfg is None or (not cfg.model_name and not cfg.serial_number):
            cfg = self.poll_device(device_id)
        if cfg.last_status == "FAILED" and not (cfg.model_name or cfg.serial_number or cfg.port_count):
            raise OperationFailed(cfg.last_error or "SNMP poll failed")
        updated = 0
        if self.rack_sync is not None:
            updated = self.rack_sync.sync_device_hardware(
                device_id, cfg.model_name, cfg.serial_number, cfg.port_count
            )
        return {
            "updated": updated,
            "model_name": cfg.model_name,
            "serial_number": cfg.serial_number,
            "port_count": cfg.port_count,
        }

    def summaries_for_devices(self, device_ids):
        if not device_ids:
            return {}
        cfgs = self.repo.list_device_snmp(device_ids)
        return {
            did: {
                "model_name": c.model_name,
                "serial_number": c.serial_number,
                "os_version": c.os_version,
                "uptime_cs": c.uptime_cs,
                "uptime_text": rules.format_uptime(c.uptime_cs),
                "port_count": c.port_count,
                "ports_up": c.ports_up,
                "ports_other": c.ports_other,
                "ports_down": c.ports_down,
                "psu_total": c.psu_total,
                "psu_on": c.psu_on,
                "psu_down": c.psu_down,
                "psu_detail": c.psu_detail,
                "slot_total": c.slot_total,
                "slot_on": c.slot_on,
                "slot_down": c.slot_down,
                "slot_detail": c.slot_detail,
                "stack_status": c.stack_status,
                "stack_source": c.stack_source,
                "stack_members": c.stack_rows,
                "cpu_percent": c.cpu_percent,
                "temperature_c": c.temperature_c,
                "temperature_detail": c.temperature_detail,
                "psu_alert_open": c.psu_alert_open,
                "slot_alert_open": c.slot_alert_open,
                "cpu_alert_open": c.cpu_alert_open,
                "temp_alert_open": c.temp_alert_open,
                "last_status": c.last_status,
                "reboot_open": c.reboot_open,
            }
            for did, c in cfgs.items()
        }

    # ---------- PSU & CPU health alerts ----------
    def cpu_threshold(self):
        if self.settings_store is None:
            return rules.DEFAULT_CPU_THRESHOLD
        try:
            val = int(self.settings_store.get("snmp_cpu_threshold") or rules.DEFAULT_CPU_THRESHOLD)
            return max(rules.MIN_CPU_THRESHOLD, min(rules.MAX_CPU_THRESHOLD, val))
        except (TypeError, ValueError):
            return rules.DEFAULT_CPU_THRESHOLD

    def _health_alerts_enabled(self):
        if self.settings_store is None:
            return True
        try:
            return self.settings_store.get("snmp_health_alert") != "0"
        except Exception:
            return True

    def open_health_alerts(self, limit=10, *, newest_first=False):
        if not self._health_alerts_enabled():
            return {"count": 0, "rows": []}
        rows, total = self.repo.list_open_health_alerts(limit, newest_first=newest_first)
        return {"count": total, "rows": rows}

    def fleet_overview(self, limit=5):
        return {**self.repo.fleet_summary(limit), "unpolled": self.unpolled_devices()}

    def _ip_window(self):
        try:
            interval = int(self.settings_store.get("snmp_poll_minutes") or 30) if self.settings_store else 30
        except (ValueError, TypeError):
            interval = 30
        # Keep readings valid across 2 full poll cycles (matching snmp-audit.sql) so slow fleet
        # sweeps do not briefly drop trailing devices out of IP Search and DAD coverage.
        minutes = max(15, min(360, interval)) * 2
        now = self.clock()
        return now, minutes

    def search_ips(self, *, query, page=1, size=10, suggest=False, kind="all", direction="asc",
                   include_config=False, destinations_only=False, owner_id=None):
        if any(type(value) is not bool for value in (suggest, include_config, destinations_only)):
            raise ValidationError("Invalid search option")
        if destinations_only:
            kinds = ("all", "interface", "route", "bgp")
            directions = ("relevance", "asc", "desc")
        else:
            kinds = ("all", "interface", "configured", "route", "bgp", "reference", "default", "broad")
            directions = ("asc", "desc")
        if kind not in kinds or direction not in directions or (destinations_only and include_config):
            raise ValidationError("Invalid search option")
        if type(page) is not int or not 1 <= page <= 1_000_000 or type(size) is not int or size not in (10, 20, 50, 100):
            raise ValidationError("Invalid IP search page")
        parsed = parse_address_query(query)
        now, minutes = self._ip_window()
        report = self.repo.search_ips(since=now-timedelta(minutes=minutes), now=now, query=parsed,
                                      page=page, size=size, suggest=suggest, kind=kind, minutes=minutes, direction=direction,
                                      include_config=include_config or kind == "configured", destinations_only=destinations_only,
                                      owner_id=owner_id)
        return {**report, "minutes": minutes}

    def duplicate_ips(self, *, query="", tier="all", page=1, group=None, subnet="", size=10):
        try:
            page = int(page)
            size = int(size)
            group = int(group) if group is not None else None
        except (ValueError, TypeError):
            raise ValidationError("Invalid duplicate report page")
        if (not 1 <= page <= 1_000_000 or (group is not None and not 1 <= group < 2**63)
                or size not in (10, 50, 100) or len(query) > 128 or "\x00" in query
                or tier not in ("all", "confirmed", "up", "risk", "other", "backup", "history", "pending", "ignored")):
            raise ValidationError("Invalid duplicate report filter")
        if tier in ("backup", "history", "pending", "ignored") and group is not None:
            raise ValidationError("This report has no live group anchor")
        if tier in ("history", "pending", "ignored") and query:
            raise ValidationError("Use the IP or CIDR filter for saved reports")
        now, minutes = self._ip_window()
        report = self.repo.duplicate_ips(since=now-timedelta(minutes=minutes), now=now, query=query.strip(),
                                         tier=tier, page=page, group=group, size=size, subnet=parse_address_query(subnet) if subnet else None)
        return {**report, "minutes": minutes}

    def change_duplicate_ignore(self, data):
        now, minutes = self._ip_window()
        if data.get("action") == "restore":
            key = data.get("id")
            if type(key) is not int or not 1 <= key < 2**63:
                raise ValidationError("Invalid ignore rule")
            return self.repo.change_ignore(now=now, ignore_id=key)
        devices = data.get("devices")
        context = data.get("context", "")
        tier = data.get("tier", "all")
        if (data.get("action") != "ignore" or tier not in ("all", "backup")
                or not isinstance(context, str) or len(context) > 128 or "\x00" in context
                or not isinstance(devices, list) or len(devices) != 2
                or any(type(d) is not int or not 1 <= d < 2**63 for d in devices)
                or devices[0] == devices[1]):
            raise ValidationError("Choose one address and two distinct devices")
        address = parse_address_query(data.get("address")).address
        if address is None:
            raise ValidationError("Use an exact IP address")
        return self.repo.change_ignore(now=now, since=now-timedelta(minutes=minutes),
                                       address=str(address), context=context, device_ids=devices, tier=tier)

    def missing_ip_devices(self, *, page=1,size=10):
        try:page,size=int(page),int(size)
        except (TypeError,ValueError):raise ValidationError("Invalid coverage page")
        if not 1<=page<=1_000_000 or size not in (10,25,50,100):
            raise ValidationError("Invalid coverage page")
        now,minutes=self._ip_window()
        return {**self.repo.missing_ip_devices(since=now-timedelta(minutes=minutes),now=now,page=page,size=size),
                "minutes":minutes}

    def duplicate_counts(self, *, coverage=False):
        now, minutes = self._ip_window()
        counts = self.repo.duplicate_counts(since=now - timedelta(minutes=minutes), now=now, coverage=coverage)
        result = {"all": counts["total"], "risk": counts["priority"] + counts["confirmed_total"]}
        if coverage:
            result["coverage"] = counts["coverage"]
        return result

    def duplicate_notices(self):
        """Operator-only bell summaries, derived from the current readings."""
        report = self.repo.analysis_summary(self.clock()) or self.duplicate_ips()
        notices = []
        for key,count,severity,label in (
            ("confirmed",report["confirmed_total"],"critical","Confirmed duplicate IP"),
            ("up",report["priority"],"warning","Duplicate IP candidate"),
        ):
            if not count:
                continue
            groups=[g for g in report["groups"] if (g["confirmed"]>0 if key=="confirmed" else
                    g["confirmed"]==0 and g["up_agents"]>=2)]
            detail=report.get("examples",{}).get("reported" if key=="confirmed" else "high",[])
            for group in groups[:2]:
                devices=list(dict.fromkeys(m["device"] for m in group["members"]))
                detail.append(group["address"]+" · "+", ".join(devices[:3]))
            notices.append({"key":"ip-duplicate-"+key,"count":count,"severity":severity,"icon":"shield",
                "title":f"{count} {label}{'s' if count!=1 else ''}","detail":"; ".join(detail) or "Open Duplicate IP",
                "page":"ip-search"})
        return notices

    def unpolled_devices(self, page=1, size=10):
        """Devices with a failed latest poll or no recorded SNMP inventory poll."""
        return self.repo.unpolled_devices(max(1, page), size if size in PAGE_SIZES else PAGE_SIZES[0])

    def health_notice(self):
        data = self.open_health_alerts(limit=5)
        return rules.health_notice(data["count"], data["rows"])

    # ---------- reboot alerts ----------
    def _reboot_alerts_enabled(self):
        if self.settings_store is None:
            return True
        try:
            return self.settings_store.get("snmp_reboot_alert") != "0"
        except Exception:
            return True

    def open_reboots(self, limit=10):
        if not self._reboot_alerts_enabled():
            return {"count": 0, "rows": []}
        rows, total = self.repo.list_open_reboots(limit)
        return {"count": total, "rows": rows}

    def reboot_notice(self):
        data = self.open_reboots(limit=5)
        return rules.reboot_notice(data["count"], data["rows"])

    def acknowledge_reboot(self, device_id):
        dev = self.devices.get_device(device_id)
        self.repo.acknowledge_reboot(device_id, self.clock())
        return dev

    def acknowledge_all_reboots(self):
        return self.repo.acknowledge_all_reboots(self.clock())
