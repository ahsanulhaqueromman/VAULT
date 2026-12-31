"""Pure unit tests for Data Center Racks domain rules and use cases."""
from dataclasses import dataclass
from datetime import datetime, timezone
import unittest

from application.racks.use_cases import RackUseCases
from domain.racks import rules
from domain.racks.entities import Rack, RackItem
from domain.shared.errors import Conflict, NotFound, ValidationError


@dataclass
class FakeDevice:
    id: int
    name: str
    ip: str
    device_type: str = "cisco_ios"
    port: int = 22
    last_status: str = "SUCCESS"
    last_run: datetime = datetime(2026, 12, 14, 0, 0, tzinfo=timezone.utc)


class MemoryRackRepo:
    def __init__(self):
        self.racks = []
        self.items = []
        self._rseq = 0
        self._iseq = 0

    def list_racks(self):
        return sorted(self.racks, key=lambda r: (r.site.lower(), r.name.lower(), r.id))

    def get_rack(self, rack_id):
        return next((r for r in self.racks if r.id == rack_id), None)

    def rack_name_in_use(self, site, name, exclude_id=None):
        s, n = site.lower(), name.lower()
        return any(r.site.lower() == s and r.name.lower() == n and r.id != exclude_id for r in self.racks)

    def save_rack(self, rack):
        if rack.id is None:
            self._rseq += 1
            rack.id = self._rseq
            rack.created_at = datetime(2026, 12, 14, 0, 0, tzinfo=timezone.utc)
            self.racks.append(rack)
        else:
            self.racks = [rack if r.id == rack.id else r for r in self.racks]
        return rack

    def delete_rack(self, rack_id):
        before = len(self.racks)
        self.racks = [r for r in self.racks if r.id != rack_id]
        self.items = [i for i in self.items if i.rack_id != rack_id]
        return len(self.racks) < before

    def list_items(self, rack_id=None):
        rows = self.items if rack_id is None else [i for i in self.items if i.rack_id == rack_id]
        return sorted(rows, key=lambda i: (-i.start_u, i.face, i.id))

    def get_item(self, item_id):
        return next((i for i in self.items if i.id == item_id), None)

    def save_item(self, item):
        if item.id is None:
            self._iseq += 1
            item.id = self._iseq
            self.items.append(item)
        else:
            self.items = [item if i.id == item.id else i for i in self.items]
        return item

    def delete_item(self, item_id):
        before = len(self.items)
        self.items = [i for i in self.items if i.id != item_id]
        return len(self.items) < before


class FakeDevices:
    def __init__(self, devices):
        self._devices = list(devices)

    def devices_by_id(self):
        return list(self._devices)

    def devices_with_pks(self, pks):
        wanted = set(pks)
        return [d for d in self._devices if d.id in wanted]


class RackRulesTests(unittest.TestCase):
    def test_validate_rack_bounds_and_defaults(self):
        clean = rules.validate_rack({"name": "  Rack-A1  ", "u_height": "42"})
        self.assertEqual(clean["name"], "Rack-A1")
        self.assertEqual(clean["site"], "Main Data Center")
        self.assertEqual(clean["u_height"], 42)
        with self.assertRaises(ValidationError):
            rules.validate_rack({"name": ""})
        with self.assertRaises(ValidationError):
            rules.validate_rack({"name": "R1", "u_height": 2})
        with self.assertRaises(ValidationError):
            rules.validate_rack({"name": "R1", "u_height": float("inf")})
        with self.assertRaises(ValidationError):
            rules.validate_rack({"name": "R1", "u_height": 42.5})
        cleaned = rules.validate_rack({"name": "R1\x00\x07", "notes": "ok\x01note"})
        self.assertEqual(cleaned["name"], "R1")
        self.assertEqual(cleaned["notes"], "oknote")

    def test_u_slot_overlap_and_front_rear_separation(self):
        existing = [
            RackItem(id=1, rack_id=1, device_id=None, label="CORE-RTR-01", start_u=39, u_size=2, face="front"),
            RackItem(id=2, rack_id=1, device_id=None, label="UPS-01", start_u=1, u_size=4, face="both"),
        ]
        # Front overlap with U39-40
        with self.assertRaises(ValidationError) as ctx:
            rules.validate_item({"label": "SW-1", "start_u": 40, "u_size": 1, "face": "front"}, 42, existing)
        self.assertEqual(ctx.exception.field, "start_u")

        # Rear slot at U40 does NOT conflict with front-only router at U39-40
        ok_rear = rules.validate_item({"label": "PDU-A", "category": "pdu", "start_u": 40, "u_size": 1, "face": "rear"}, 42, existing)
        self.assertEqual(ok_rear["face"], "rear")

        # Rear slot at U4 DOES conflict with full-depth ("both") UPS at U1-U4
        with self.assertRaises(ValidationError):
            rules.validate_item({"label": "Rear-Fan", "start_u": 4, "u_size": 1, "face": "rear"}, 42, existing)

        # Out-of-bounds top
        with self.assertRaises(ValidationError):
            rules.validate_item({"label": "SW-2", "start_u": 42, "u_size": 2, "face": "front"}, 42, existing)

        # Editing the same item excludes itself from overlap check
        ok_self = rules.validate_item({"label": "CORE-RTR-01", "start_u": 39, "u_size": 2, "face": "front"}, 42, existing, exclude_id=1)
        self.assertEqual(ok_self["start_u"], 39)

    def test_free_slot_and_rack_shrink_guard(self):
        items = [RackItem(id=1, rack_id=1, device_id=None, label="ODF", start_u=41, u_size=2, face="front")]
        self.assertEqual(rules.free_slot(42, items, u_size=2, face="front"), 39)
        with self.assertRaises(ValidationError):
            rules.validate_rack_shrink(40, items)
        rules.validate_rack_shrink(42, items)


class RackUseCaseTests(unittest.TestCase):
    def make_uc(self):
        devs = [
            FakeDevice(1, "CORE-RTR-01", "103.28.121.1"),
            FakeDevice(2, "DHAKA-CORE-SW2", "10.252.0.188", last_status="FAILED"),
        ]
        return RackUseCases(MemoryRackRepo(), FakeDevices(devs))

    def test_create_duplicate_and_overview_without_ping_clutter(self):
        uc = self.make_uc()
        r1 = uc.create_rack({"site": "BdREN Core DC", "name": "Rack-A1", "u_height": 42, "power_budget_w": 2000})
        with self.assertRaises(Conflict):
            uc.create_rack({"site": "bdren core dc", "name": "rack-a1", "u_height": 42})

        it1, _ = uc.mount_item(r1.id, {"device_id": 1, "category": "router", "start_u": 40, "u_size": 2, "power_w": 450})
        it2, _ = uc.mount_item(r1.id, {"device_id": 2, "category": "switch", "start_u": 29, "u_size": 1, "power_w": 150})
        self.assertEqual(it1.label, "CORE-RTR-01")
        self.assertEqual(it2.label, "DHAKA-CORE-SW2")

        ov = uc.overview()
        self.assertEqual(ov["summary"]["racks"], 1)
        self.assertEqual(ov["summary"]["occupied_u"], 3)
        self.assertEqual(ov["summary"]["free_u"], 39)
        self.assertEqual(ov["summary"]["linked_devices"], 2)
        self.assertEqual(ov["summary"]["power_w"], 600)
        self.assertEqual(ov["summary"]["power_pct"], 30)
        self.assertNotIn("online", ov["summary"])
        self.assertNotIn("offline", ov["summary"])
        self.assertNotIn("ping", ov["racks"][0]["items"][0]["device"])
        self.assertEqual(ov["racks"][0]["stats"]["power_pct"], 30)
        self.assertEqual(len(ov["sites"]), 1)
        self.assertEqual(ov["sites"][0]["site"], "BdREN Core DC")
        self.assertEqual(ov["sites"][0]["power_pct"], 30)

        # Move device down 1U cleanly, then unmount
        moved, _ = uc.update_item(it2.id, {"label": "DHAKA-CORE-SW2", "category": "switch", "start_u": 28, "u_size": 1, "face": "front"})
        self.assertEqual(moved.start_u, 28)
        uc.unmount_item(it2.id)
        self.assertEqual(uc.overview()["summary"]["items"], 1)

    def test_many_sites_summary_and_alphabetical_ordering(self):
        uc = self.make_uc()
        # Create 120 sites in reverse order with multiple racks in one site
        for i in range(120, 0, -1):
            r = uc.create_rack({"site": f"Site-{i:03d} PoP", "name": "Rack-A1", "u_height": 42, "power_budget_w": 2000})
            if i % 30 == 0:
                uc.mount_item(r.id, {"label": f"CORE-SW-{i}", "category": "switch", "start_u": 40, "u_size": 2, "power_w": 300})
        extra = uc.create_rack({"site": "Site-001 PoP", "name": "Rack-A2", "u_height": 24, "power_budget_w": 1500})
        uc.mount_item(extra.id, {"label": "POP-RTR-02", "category": "router", "start_u": 20, "u_size": 2, "power_w": 250})

        ov = uc.overview()
        self.assertEqual(ov["summary"]["sites"], 120)
        self.assertEqual(ov["summary"]["racks"], 121)
        self.assertEqual(ov["sites"][0]["site"], "Site-001 PoP")
        self.assertEqual(ov["sites"][0]["racks"], 2)
        self.assertEqual(ov["sites"][0]["total_u"], 66)
        self.assertEqual(ov["sites"][0]["occupied_u"], 2)
        self.assertEqual(ov["sites"][0]["power_pct"], 7)
        self.assertEqual(ov["sites"][-1]["site"], "Site-120 PoP")

    def test_invalid_device_and_missing_rack_raise_clean_errors(self):
        uc = self.make_uc()
        with self.assertRaises(NotFound):
            uc.mount_item(999, {"label": "X", "start_u": 1})
        r = uc.create_rack({"name": "Rack-B1"})
        with self.assertRaises(ValidationError):
            uc.mount_item(r.id, {"device_id": 999, "label": "Missing", "start_u": 1})

    def test_rack_pdf_generates_valid_pdf_bytes_and_safe_filename(self):
        from infrastructure.racks import pdf_report

        devs = [FakeDevice(1, "CORE-RTR-01", "103.28.121.1")]
        uc = RackUseCases(MemoryRackRepo(), FakeDevices(devs), pdf=pdf_report)
        r = uc.create_rack({
            "site": "BdREN Core <DC> / Dhaka",
            "name": "Rack-A1 \"Main\"",
            "room": "Hall 1 & Row A",
            "u_height": 42,
            "power_budget_w": 6000,
            "notes": "Primary BGP/MPLS core & A+B PDU feed",
        })
        uc.mount_item(r.id, {"device_id": 1, "category": "router", "model_name": "Cisco ASR-9904", "start_u": 39, "u_size": 3, "face": "both", "power_w": 1150, "serial_number": "FOC2419R001"})
        uc.mount_item(r.id, {"label": "ODF-144F", "category": "odf", "model_name": "144F Patch Panel", "start_u": 37, "u_size": 2, "face": "front", "port_count": 48})
        uc.mount_item(r.id, {"label": "PDU-REAR-A", "category": "pdu", "start_u": 8, "u_size": 1, "face": "rear", "power_w": 180})

        pdf_dual, fname = uc.rack_pdf(r.id, face="auto", top_down=True, generated_by="admin")
        self.assertTrue(pdf_dual.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_dual), 2000)
        self.assertEqual(fname, "BdREN_Core_DC_Dhaka_Rack-A1_Main_elevation.pdf")

        pdf_single, _ = uc.rack_pdf(r.id, face="front", top_down=False)
        self.assertTrue(pdf_single.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_single), 2000)

        with self.assertRaises(NotFound):
            uc.rack_pdf(999)

    def test_rack_only_device_with_vendor_and_mgmt_ip_is_independent_of_backup_inventory(self):
        from infrastructure.racks import pdf_report

        uc = RackUseCases(MemoryRackRepo(), FakeDevices([]), pdf=pdf_report)
        r = uc.create_rack({"site": "Edge PoP", "name": "Cab-01", "u_height": 24})
        with self.assertRaises(ValidationError):
            uc.mount_item(r.id, {"label": "BAD-SW", "mgmt_ip": "10.0.0.1 bad", "start_u": 1})

        item, _ = uc.mount_item(r.id, {
            "label": "POP-ACC-SW-01",
            "category": "switch",
            "vendor": "Huawei",
            "model_name": "S5735-L24T4S",
            "mgmt_ip": "10.252.0.55",
            "start_u": 20,
            "u_size": 1,
            "power_w": 65,
        })
        ov = uc.overview()
        self.assertEqual(ov["devices"], [])
        mounted = ov["racks"][0]["items"][0]
        self.assertEqual(mounted["source"], "rack")
        self.assertEqual(mounted["vendor"], "Huawei")
        self.assertEqual(mounted["mgmt_ip"], "10.252.0.55")
        self.assertEqual(mounted["display_ip"], "10.252.0.55")
        self.assertIsNone(mounted["device"])

        uc.update_item(item.id, {
            "rack_id": r.id,
            "label": item.label,
            "category": "switch",
            "vendor": "Huawei",
            "model_name": "S5735-L24T4S",
            "mgmt_ip": "10.252.0.55",
            "start_u": 18,
            "u_size": 1,
            "face": "front",
        })
        moved = uc.rack_detail_payload(r.id)["items"][0]
        self.assertEqual(moved["start_u"], 18)
        self.assertEqual(moved["vendor"], "Huawei")
        self.assertEqual(moved["mgmt_ip"], "10.252.0.55")

        pdf_bytes, _ = uc.rack_pdf(r.id)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))

    def test_linked_item_display_ip_prefers_live_device_ip(self):
        uc = self.make_uc()
        r = uc.create_rack({"site": "DC", "name": "Rack-Live", "u_height": 42})
        uc.mount_item(r.id, {"device_id": 1, "mgmt_ip": "10.99.99.99", "start_u": 10, "u_size": 1})
        item = uc.rack_detail_payload(r.id)["items"][0]
        self.assertEqual(item["display_ip"], "103.28.121.1")


class RackMenuStructureTests(unittest.TestCase):
    def _fake_user(self, role):
        ranks = {"viewer": 0, "operator": 1, "admin": 2}
        return type("U", (), {"has_role": staticmethod(lambda req: ranks[role] >= ranks[req])})()

    def test_rack_diagram_submenu_structure_and_assets_exist(self):
        from pathlib import Path
        from core.pages import menu_for

        root = Path(__file__).resolve().parents[3]
        viewer_groups = {g["group"]: g["items"] for g in menu_for(self._fake_user("viewer"))}
        self.assertEqual([p.key for p in viewer_groups["Network"]], ["devices", "backups", "reports"])
        dd, = viewer_groups["Tools"]
        self.assertEqual(dd["submenu"], "Rack Diagram")
        for role in ("operator", "admin"):
            groups = menu_for(self._fake_user(role))
            self.assertEqual([g["group"] for g in groups][1:4], ["Network", "Tools", "Operations"])
            self.assertEqual([p.key for p in groups[1]["items"]], ["devices", "backups", "reports"])
            search, racks = groups[2]["items"]
            self.assertEqual(search.key, "ip-search")
            self.assertEqual(racks, dd)
        self.assertEqual(dd["icon"], "racks")
        self.assertEqual([p.key for p in dd["pages"]], ["racks", "racks-sites", "racks-equipment", "racks-capacity"])
        self.assertEqual([p.title for p in dd["pages"]], ["Rack Elevation", "Sites & Cabinets", "Mounted Assets", "Space & Power"])

        admin_groups = {g["group"]: g["items"] for g in menu_for(self._fake_user("admin"))}
        rad_dd = next((i for i in admin_groups["Access Control"] if isinstance(i, dict) and i.get("submenu") == "RADIUS / AAA"), None)
        self.assertIsNotNone(rad_dd)
        self.assertEqual(rad_dd["icon"], "shield")

        for tpl in ("index.html", "sites.html", "equipment.html", "capacity.html", "_dialogs.html"):
            self.assertTrue((root / "presentation" / "templates" / "racks" / tpl).is_file(), f"Missing template {tpl}")
        for icon in ("rack-elevation.svg", "rack-sites.svg", "rack-equipment.svg", "rack-capacity.svg"):
            self.assertTrue((root / "presentation" / "templates" / "components" / "icons" / icon).is_file(), f"Missing icon {icon}")


if __name__ == "__main__":
    unittest.main()
