"""Devices - use cases: every action on the device inventory.

They apply the domain rules and talk to the outside only through ports (DeviceRepository, SecretBox,
InitialBackup), so they run the same against PostgreSQL or the in-memory fakes of the unit tests.
Presentation gets an instance from the composition root (config/container.py).
"""
from contextlib import contextmanager
import logging

from domain.devices import rules
from domain.devices.entities import CredentialGroup, Device, ImportResult
from domain.shared.errors import Conflict, NotFound, OperationFailed, PermissionDenied, ValidationError


class DeviceUseCases:
    def __init__(self, repo, box, initial_backup, pings=None, snmp=None, inventory_policy=None):
        """pings: the ping monitor (latest() -> {"<id>": {"up", "ms"}} or None); used by inventory_page."""
        self.repo, self.box, self.initial_backup, self.pings = repo, box, initial_backup, pings
        self.snmp = snmp
        self.inventory_policy = inventory_policy

    def _authorize_destination(self, actor):
        if self.inventory_policy and self.inventory_policy() and not actor.is_admin:
            raise PermissionDenied("Only an administrator can add or change a device address "
                                   "when Device Inventory controls network access.")

    # ---------- reads ----------
    def list_by_ip(self):
        """Every device in IP order (the Device Inventory table)."""
        return sorted(self.repo.list_all(), key=rules.ip_sort_key)

    def search_directory(self):
        return self.repo.search_directory()

    def device_count(self):
        return self.repo.device_count()

    def inventory_page(
        self,
        q="",
        flt="all",
        sort="priority",
        direction=1,
        page=1,
        size=10,
        *,
        hw_severity=None,
        hw_ip_severity=None,
        ids_only=False,
    ):
        """One page of the Device Inventory table (search, filter chip, sort, page) plus the chip counts, so the
        browser never loads 20,000 devices to show 10. Online / Offline come from the ping monitor's latest sweep."""
        ping = (self.pings.latest() if self.pings else None) or {}
        index = self.repo.inventory_index(search=bool(q), sort=sort)
        # Priority already uses the unique device ID as its tie-breaker.
        if sort in rules.INVENTORY_SORTS and sort != "priority":
            index.sort(key=rules.ip_sort_key)
        result = rules.inventory_page(
            index,
            ping,
            q,
            flt,
            sort,
            direction,
            page,
            size,
            hw_severity=hw_severity,
            hw_ip_severity=hw_ip_severity,
        )
        if ids_only:
            return {"ids": [d.id for d in result["found"]]}
        visible = result["rows"]
        details = {d.id: d for d in self.repo.list_all(ids=[d.id for d in visible])}
        result["rows"] = [details[d.id] for d in visible if d.id in details]
        return result

    def list_by_id(self):
        """Every device in the order it was added (exports)."""
        return self.repo.list_all()

    def get(self, device_id):
        device = self.repo.get(device_id)
        if device is None:
            raise NotFound("Device not found")
        return device

    # ---------- add / edit / delete ----------
    @contextmanager
    def create_inventory(self, payload, actor, *, lines=None):
        """Commit inventory, profile assignments and the caller's audit entries together."""
        profile = payload.get("snmp_profile_id")
        credential = payload.get("credential_id")
        with self.repo.atomic():
            if lines is None:
                result = ImportResult(created=[self.add(payload, credential, actor)], skipped=[])
            else:
                result = self.import_lines(payload, lines, credential, actor)
            if profile not in (None, "", 0, "0"):
                for device in result.created:
                    self.snmp.assign_device_profile(device.id, profile)
            yield result

    def add(self, payload, credential_id, actor):
        """Add one device (the IP must be unique). A saved login is used only by an administrator."""
        self._authorize_destination(actor)
        data = rules.validate(payload)
        rules.require_basics(data)
        if data.password is None:
            rules.check_saved_login(credential_id, actor)
        self._unique(data.ip)
        device = Device(ip=data.ip, device_type=data.device_type).apply(data, self.box)
        if data.password is None:
            self._use_saved_login(device, credential_id)
        device.created_by_id, device.created_by_name = actor.id, actor.username
        return self.repo.save(device)

    def update(self, device_id, payload, credential_id, actor):
        """Change one device; an empty password keeps the saved one (see rules.check_move for new addresses)."""
        data = rules.validate(payload)
        rules.require_basics(data)
        self._unique(data.ip, exclude_id=device_id)
        with self.repo.edit(device_id) as device:
            if device.ip != data.ip:
                self._authorize_destination(actor)
            if data.password is None:
                rules.check_saved_login(credential_id, actor)
            rules.check_move(device, data, actor)
            reset_snapshot = device.ip != data.ip or payload.get("hardware_replaced") is True
            device.apply(data, self.box)
            if data.password is None:
                self._use_saved_login(device, credential_id)
            if reset_snapshot:
                device.last_status, device.last_run = "", None
            saved = self.repo.save(device, reset_backup=reset_snapshot)
            if self.snmp is not None:
                if "snmp_profile_id" in payload:
                    self.snmp.assign_device_profile(device_id, payload["snmp_profile_id"])
                if reset_snapshot:
                    self.snmp.reset_device_snapshot(device_id)
            return saved

    def set_backup_enabled(self, device_id, value):
        enabled = rules.backup_enabled(value)
        with self.repo.edit(device_id) as device:
            changed = device.backup_enabled != enabled
            device.backup_enabled = enabled
            return self.repo.save(device), changed

    def delete(self, device_id):
        """Remove one device (its backup files stay on disk). Returns it, for the audit text."""
        device = self.get(device_id)
        self.repo.delete(device_id)
        return device

    def delete_many(self, ids, delete_all=False):
        """Remove these devices; no ids needs an explicit delete_all. Returns how many were removed."""
        if not ids and not delete_all:
            raise ValidationError("Select at least one device to delete")
        return self.repo.delete_many(ids or None)

    def import_lines(self, payload, lines, credential_id, actor):
        """One device per pasted line ("ip" or "ip name"), all with the same settings."""
        self._authorize_destination(actor)
        base = rules.validate(payload)
        if not base.device_type:
            raise ValidationError("Choose the device type", field="device_type")
        if base.password is None:
            rules.check_saved_login(credential_id, actor)
        existing = self.repo.existing_ips()
        created, skipped = [], []
        for ip, name in rules.parse_lines(lines):
            reason = rules.import_skip_reason(ip, existing)
            if reason:
                skipped.append({"ip": ip[:64], "reason": reason})
                continue
            data = base.with_address(ip, name[:rules.NAME_MAX])
            device = Device(ip=ip, device_type=data.device_type).apply(data, self.box)
            if base.password is None and credential_id not in (None, ""):
                self._use_saved_login(device, credential_id)
            device.created_by_id, device.created_by_name = actor.id, actor.username
            try:
                created.append(self.repo.save(device))
            except Conflict:
                skipped.append({"ip": ip[:64], "reason": "already exists"})
            existing.add(ip)
        return ImportResult(created=created, skipped=skipped)

    def start_save_backup(self, devices, actor, *, edited=False):
        """Dispatch after the save commits so the worker reads the new connection settings."""
        if not devices:
            return None, "not_needed"
        devices = [d for d in devices if d.backup_enabled]
        if not devices:
            return None, "paused"
        try:
            job = self.initial_backup.start([d.id for d in devices], actor.username, edited=edited)
        except Exception:
            logging.getLogger("dbms").exception("Backup dispatch failed after saving %d device(s)", len(devices))
            return None, "failed"
        if not job:
            return None, "not_needed"
        return job, "queued" if job == "queued" else "started"

    # ---------- saved logins ----------
    def credential_groups(self):
        """Login profiles (username + the devices that use it). Passwords are compared, never returned."""
        groups = {}
        for d in self.repo.with_login():
            try:
                key = (d.username, self.box.decrypt(d.password))
            except Exception:
                continue
            group = groups.setdefault(key, CredentialGroup(credential_id=d.id, username=d.username))
            group.devices.append({"id": d.id, "name": d.name, "ip": d.ip})
        return sorted(groups.values(), key=lambda g: (-g.count, g.username.lower(), g.credential_id))

    def reveal_password(self, credential_id):
        """The plain password of a saved login (administrators only; the view audits it)."""
        login = self._saved_login(credential_id, missing=NotFound("Saved credential was not found"))
        try:
            password = self.box.decrypt(login.password)
        except Exception:
            raise OperationFailed("Saved credential could not be decrypted")
        if not password:
            raise ValidationError("The selected saved login has no username or password")
        return login, password

    def apply_login(self, ids, username, password, credential_id, actor):
        """One username + password on several devices. Returns (updated count, username used)."""
        if not ids:
            raise ValidationError("Select at least one device")
        if username is not None and not isinstance(username, str):
            raise ValidationError("Username must be text", field="username")
        if isinstance(username, str) and len(username) > rules.USERNAME_MAX:
            raise ValidationError(f"Username can be at most {rules.USERNAME_MAX} characters", field="username")
        if password is not None and not isinstance(password, str):
            raise ValidationError("Password must be text", field="password")
        if username and password:
            encrypted = self.box.encrypt(password)
        elif credential_id not in (None, ""):
            rules.check_saved_login(credential_id, actor)
            login = self._saved_login(credential_id)
            username, encrypted = login.username, login.password
        else:
            raise ValidationError("Select a saved username or enter a username and password")
        return self.repo.set_login(ids, username, encrypted), username

    # ---------- results written by the backup engine ----------
    def record_backup_status(self, device_id, status, name=""):
        """Last status and time, and the hostname read from the device (kept in step with the inventory).
        Runs inside the backup's own transaction."""
        self.repo.record_backup_status(device_id, status, (name or "")[:rules.NAME_MAX])

    # ---------- helpers ----------
    def _unique(self, ip, exclude_id=None):
        if self.repo.ip_in_use(ip, exclude_id=exclude_id):
            raise Conflict("A device with this IP address already exists", field="ip")

    def _saved_login(self, credential_id, missing=None):
        login = self.repo.saved_login(credential_id)
        if login is None:
            raise missing or ValidationError("Selected saved credential is no longer available")
        if not login.username or not login.password:
            raise ValidationError("The selected saved login is incomplete")
        return login

    def _use_saved_login(self, device, credential_id):
        """Copy a saved encrypted login server-side; the plain password never reaches the browser."""
        if credential_id in (None, ""):
            return
        login = self._saved_login(credential_id)
        device.username, device.password = login.username, login.password


class DeviceTools:
    def __init__(self, store):
        self.store = store

    def flags(self, user_id, ids):
        return self.store.inventory_flags(user_id, ids)

    def overview(self, user_id):
        return self.store.overview(user_id)

    def pin(self, user_id, pk, enabled):
        if type(enabled) is not bool:
            raise ValidationError("Choose whether to pin this device")
        self.store.set_pin(user_id, pk, enabled)

    def maintenance(self, pk, minutes):
        if type(minutes) is not int or minutes not in (0, 15, 30, 60, 120, 240, 480, 1440):
            raise ValidationError("Choose a maintenance duration of up to 24 hours")
        return self.store.maintenance(pk, minutes)

    def acknowledge(self, pk, event_id):
        self.store.acknowledge(pk, event_id)

    def search_ports(self, text, offset):
        text = text.strip()
        if not 2 <= len(text) <= 120 or "\x00" in text:
            raise ValidationError("Enter 2 to 120 characters to search ports")
        return self.store.search_ports(text, max(0, min(offset, 10000000)))
