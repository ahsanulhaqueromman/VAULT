"""Racks use cases: manage Data Center racks, mount/move/unmount devices, and summarize DCIM capacity."""
import contextlib

from domain.racks import rules
from domain.racks.entities import Rack, RackItem
from domain.shared.errors import Conflict, NotFound, ValidationError


def _device_summary(device, snmp_by_dev=None):
    return {
        "id": device.id,
        "name": device.name,
        "ip": device.ip,
        "port": device.port,
        "device_type": device.device_type,
        "last_status": device.last_status,
        "last_run": device.last_run,
        "snmp": (snmp_by_dev or {}).get(device.id),
    }


def _item_dict(item, devices_by_id, snmp_by_dev=None):
    dev = devices_by_id.get(item.device_id) if item.device_id is not None else None
    cat = rules.CATEGORIES.get(item.category, rules.CATEGORIES["other"])
    display_ip = (dev.ip if dev else "") or item.mgmt_ip
    return {
        "id": item.id,
        "rack_id": item.rack_id,
        "device_id": item.device_id,
        "label": item.label,
        "category": item.category,
        "category_label": cat["label"],
        "group": cat["group"],
        "vendor": item.vendor,
        "model_name": item.model_name,
        "mgmt_ip": item.mgmt_ip,
        "display_ip": display_ip,
        "source": "inventory" if dev else "rack",
        "serial_number": item.serial_number,
        "start_u": item.start_u,
        "end_u": item.start_u + item.u_size - 1,
        "u_size": item.u_size,
        "face": item.face,
        "power_w": item.power_w,
        "port_count": item.port_count,
        "notes": item.notes,
        "device": _device_summary(dev, snmp_by_dev) if dev else None,
    }


def _rack_dict(rack, rack_items, devices_by_id, snmp_by_dev=None):
    stats = rules.rack_stats(rack, rack_items)
    return {
        "id": rack.id,
        "name": rack.name,
        "site": rack.site,
        "room": rack.room,
        "u_height": rack.u_height,
        "depth_mm": rack.depth_mm,
        "power_budget_w": rack.power_budget_w,
        "notes": rack.notes,
        "created_at": rack.created_at,
        "stats": stats,
        "items": [_item_dict(item, devices_by_id, snmp_by_dev) for item in rack_items],
    }


class RackUseCases:
    def __init__(self, repo, devices, pdf=None, snmp=None):
        self.repo, self.devices, self.pdf, self.snmp = repo, devices, pdf, snmp

    def _require_rack(self, rack_id):
        rack = self.repo.get_rack(rack_id)
        if rack is None:
            raise NotFound("Rack not found")
        return rack

    def _require_item(self, item_id):
        item = self.repo.get_item(item_id)
        if item is None:
            raise NotFound("Mounted rack unit not found")
        return item

    def _lock_racks(self, *rack_ids):
        if hasattr(self.repo, "lock_racks"):
            return self.repo.lock_racks(rack_ids)
        return contextlib.nullcontext()

    def _resolve_device(self, raw_device_id):
        if raw_device_id in (None, "", 0, "0"):
            return None
        if isinstance(raw_device_id, bool):
            raise ValidationError("Selected device is invalid", field="device_id")
        try:
            pk = int(raw_device_id)
        except (TypeError, ValueError, OverflowError):
            raise ValidationError("Selected device is invalid", field="device_id")
        if pk < 1:
            raise ValidationError("Selected device is invalid", field="device_id")
        found = self.devices.devices_with_pks([pk])
        if not found:
            raise ValidationError("Selected device no longer exists in Device Inventory", field="device_id")
        return found[0]

    def overview(self):
        racks = self.repo.list_racks()
        items = self.repo.list_items()
        all_devices = self.devices.devices_by_id()
        devices_by_id = {d.id: d for d in all_devices}
        snmp_by_dev = self.snmp.summaries_for_devices([d.id for d in all_devices]) if self.snmp is not None else {}

        by_rack = {}
        mounted_dev_ids = set()
        for item in items:
            by_rack.setdefault(item.rack_id, []).append(item)
            if item.device_id is not None:
                mounted_dev_ids.add(item.device_id)

        rack_rows = []
        for rack in racks:
            rack_items = sorted(by_rack.get(rack.id, []), key=lambda i: (-i.start_u, i.face))
            rack_rows.append(_rack_dict(rack, rack_items, devices_by_id, snmp_by_dev))

        return {
            "summary": rules.overview_summary(rack_rows),
            "sites": rules.site_summaries(rack_rows),
            "racks": rack_rows,
            "devices": [
                {
                    "id": d.id,
                    "name": d.name,
                    "ip": d.ip,
                    "port": d.port,
                    "device_type": d.device_type,
                    "last_status": d.last_status,
                    "mounted": d.id in mounted_dev_ids,
                    "snmp": snmp_by_dev.get(d.id),
                }
                for d in all_devices
            ],
            "categories": rules.CATEGORIES,
            "groups": rules.GROUP_LABELS,
            "faces": rules.FACE_LABELS,
        }

    def rack_detail_payload(self, rack_id):
        rack = self._require_rack(rack_id)
        rack_items = sorted(self.repo.list_items(rack.id), key=lambda i: (-i.start_u, i.face))
        needed_ids = sorted({i.device_id for i in rack_items if i.device_id is not None})
        devices_by_id = {d.id: d for d in self.devices.devices_with_pks(needed_ids)} if needed_ids else {}
        snmp_by_dev = self.snmp.summaries_for_devices(needed_ids) if (self.snmp is not None and needed_ids) else {}
        payload = _rack_dict(rack, rack_items, devices_by_id, snmp_by_dev)
        payload["categories"] = rules.CATEGORIES
        payload["groups"] = rules.GROUP_LABELS
        payload["faces"] = rules.FACE_LABELS
        return payload

    def rack_pdf(self, rack_id, *, face="auto", top_down=True, generated_by=""):
        if self.pdf is None:
            raise NotFound("PDF report generator is unavailable")
        chosen_face = face if face in {"auto", "front", "rear", "both"} else "auto"
        payload = self.rack_detail_payload(rack_id)
        return self.pdf.build_rack_pdf(
            payload,
            face=chosen_face,
            top_down=bool(top_down),
            generated_by=str(generated_by or ""),
        )

    def create_rack(self, data):
        clean = rules.validate_rack(data)
        if self.repo.rack_name_in_use(clean["site"], clean["name"]):
            raise Conflict(f"Rack '{clean['name']}' already exists in {clean['site']}", field="name")
        saved = self.repo.save_rack(Rack(id=None, **clean))
        return saved

    def update_rack(self, rack_id, data):
        with self._lock_racks(rack_id):
            rack = self._require_rack(rack_id)
            clean = rules.validate_rack(data)
            if self.repo.rack_name_in_use(clean["site"], clean["name"], exclude_id=rack_id):
                raise Conflict(f"Rack '{clean['name']}' already exists in {clean['site']}", field="name")
            rules.validate_rack_shrink(clean["u_height"], self.repo.list_items(rack_id))
            updated = Rack(id=rack.id, created_at=rack.created_at, **clean)
            return self.repo.save_rack(updated)

    def delete_rack(self, rack_id):
        rack = self._require_rack(rack_id)
        self.repo.delete_rack(rack_id)
        return rack

    def mount_item(self, rack_id, data):
        device = self._resolve_device(data.get("device_id"))
        default_label = (device.name or device.ip) if device else ""
        with self._lock_racks(rack_id):
            rack = self._require_rack(rack_id)
            existing = self.repo.list_items(rack.id)
            clean = rules.validate_item(data, rack.u_height, existing, default_label=default_label)
            item = RackItem(id=None, rack_id=rack.id, device_id=device.id if device else None, **clean)
            return self.repo.save_item(item), rack

    def update_item(self, item_id, data):
        existing_item = self._require_item(item_id)
        old_rack_id = existing_item.rack_id
        raw_rack = data.get("rack_id") or old_rack_id
        if isinstance(raw_rack, bool):
            raise ValidationError("Target rack is invalid", field="rack_id")
        try:
            target_rack_id = int(raw_rack)
        except (TypeError, ValueError, OverflowError):
            raise ValidationError("Target rack is invalid", field="rack_id")
        raw_dev = data["device_id"] if "device_id" in data else existing_item.device_id
        device = self._resolve_device(raw_dev)
        with self._lock_racks(old_rack_id, target_rack_id):
            existing_item = self._require_item(item_id)
            if existing_item.rack_id not in (old_rack_id, target_rack_id):
                with self._lock_racks(old_rack_id, existing_item.rack_id, target_rack_id):
                    existing_item = self._require_item(item_id)
                    return self._save_updated_item(existing_item, target_rack_id, device, data)
            return self._save_updated_item(existing_item, target_rack_id, device, data)

    def _save_updated_item(self, existing_item, target_rack_id, device, data):
        rack = self._require_rack(target_rack_id)
        default_label = (device.name or device.ip) if device else existing_item.label
        sibling_items = self.repo.list_items(rack.id)
        clean = rules.validate_item(
            data, rack.u_height, sibling_items, exclude_id=existing_item.id, default_label=default_label
        )
        updated = RackItem(
            id=existing_item.id,
            rack_id=rack.id,
            device_id=device.id if device else None,
            **clean,
        )
        return self.repo.save_item(updated), rack

    def unmount_item(self, item_id):
        item = self._require_item(item_id)
        rack = self.repo.get_rack(item.rack_id)
        self.repo.delete_item(item_id)
        return item, rack
