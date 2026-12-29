"""In-memory adapters for the devices ports (no Django, no database)."""
import copy
from contextlib import contextmanager
from datetime import datetime, timezone

from domain.devices.entities import SavedLogin
from domain.shared.errors import NotFound


class FakeBox:
    """Reversible stand-in for Fernet: "enc:<plain>"."""

    def encrypt(self, plain):
        return f"enc:{plain}" if plain else ""

    def decrypt(self, token):
        if not token:
            return ""
        if not token.startswith("enc:"):
            raise ValueError("bad token")
        return token[4:]


class FakeRepo:
    def __init__(self, devices=()):
        self.rows, self.next_id = {}, 1
        for d in devices:
            self.save(d)

    def get(self, device_id):
        d = self.rows.get(device_id)
        return copy.deepcopy(d) if d else None

    def list_all(self, ids=None):
        return [copy.deepcopy(self.rows[k]) for k in sorted(self.rows) if ids is None or k in ids]

    def inventory_index(self, *, search, sort):
        return self.list_all()

    def search_directory(self):
        return [{k: getattr(d, k) for k in ("id", "name", "ip", "device_type", "last_status")}
                for d in self.list_all()]

    def device_count(self):
        return len(self.rows)

    def ip_in_use(self, ip, exclude_id=None):
        return any(d.ip == ip and k != exclude_id for k, d in self.rows.items())

    def existing_ips(self):
        return {d.ip for d in self.rows.values()}

    @contextmanager
    def atomic(self):
        previous = copy.deepcopy(self.rows)
        try:
            yield
        except Exception:
            self.rows = previous
            raise

    @contextmanager
    def edit(self, device_id):
        device = self.get(device_id)
        if device is None:
            raise NotFound("Device not found")
        yield device

    def save(self, device, *, reset_backup=False):
        if device.id is None:
            device.id, self.next_id = self.next_id, self.next_id + 1
            device.created_at = datetime.now(timezone.utc)
        self.rows[device.id] = copy.deepcopy(device)
        return device

    def delete(self, device_id):
        self.rows.pop(device_id, None)

    def delete_many(self, ids):
        keys = list(self.rows) if ids is None else [k for k in ids if k in self.rows]
        for k in keys:
            del self.rows[k]
        return len(keys)

    def saved_login(self, credential_id):
        try:
            d = self.rows.get(int(credential_id))
        except (TypeError, ValueError):
            return None
        return SavedLogin(d.id, d.username, d.password) if d else None

    def with_login(self):
        return [copy.deepcopy(self.rows[k]) for k in sorted(self.rows, reverse=True)
                if self.rows[k].username and self.rows[k].password]

    def set_login(self, ids, username, password):
        n = 0
        for k in ids:
            if k in self.rows:
                self.rows[k].username, self.rows[k].password, n = username, password, n + 1
        return n

    def record_backup_status(self, device_id, status, name="", *, expected_ip=None):
        d = self.rows[device_id]
        if expected_ip is not None and d.ip != expected_ip:
            return 0
        d.last_status, d.last_run = status, datetime.now(timezone.utc)
        if name:
            d.name = name
        return 1


class FakeInitialBackup:
    def __init__(self, job="job-1"):
        self.job, self.calls = job, []

    def start(self, device_ids, started_by, *, edited=False):
        self.calls.append((list(device_ids), started_by, edited))
        return self.job
