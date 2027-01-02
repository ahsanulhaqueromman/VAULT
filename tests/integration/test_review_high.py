"""Regression checks against PostgreSQL. No network equipment is contacted."""
from unittest.mock import patch

from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from config import container
from domain.shared.errors import Conflict
from domain.snmp.entities import InterfaceRow, SnmpSnapshot
from domain.snmp.ip_inventory import AddressInventory
from infrastructure.accounts.models import User
from infrastructure.devices.models import Device, PortReading
from infrastructure.racks.models import Rack, RackItem
from infrastructure.snmp.ip_report import ANALYSIS_LOCK, analysis_tick
from infrastructure.snmp.models import DeviceSnmp


class PublicationTests(TestCase):
    def setUp(self):
        self.uc = container.snmp()
        self.device = Device.objects.create(ip="192.0.2.45", name="lab", device_type="cisco_ios")
        self.client.force_login(User.objects.create(username="test-operator", role="operator"))
        self.configure("scope-A")

    def configure(self, community):
        self.uc.update_device_snmp(self.device.pk, dict(enabled=True, version_override="v2c",
                                                        community_override=community))

    def test_live_change_does_not_persist_or_cache_rejected_ports(self):
        def change(target):
            self.configure("scope-B")
            return [InterfaceRow(8, "Old8", "Old8", "", 6, "up", "up", 1000, 1500,
                                 "", 0, 0, 0, 0, True)], []

        with patch.object(self.uc.client, "poll_live", side_effect=change):
            with self.assertRaises(Conflict):
                self.uc.live_device_page(self.device.pk, owner_id=1, fresh=True)
        self.assertFalse(PortReading.objects.filter(device=self.device).exists())
        self.assertFalse(DeviceSnmp.objects.get(device=self.device).port_count)
        self.assertNotIn(self.device.pk, self.uc._live_cache)

    def test_default_profile_change_during_live_read_without_device_settings(self):
        other = Device.objects.create(name="default-only", ip="192.0.2.49", device_type="cisco_ios")
        profile = self.uc.create_profile({"name": "default", "community": "example", "is_default": True})

        def change(target):
            self.uc.update_profile(profile.id, {"name": "default", "community": "changed", "is_default": True})
            return [], []

        with patch.object(self.uc.client, "poll_live", side_effect=change):
            response = self.client.get(f"/api/snmp/devices/{other.pk}/live?fresh=1", secure=True)
        self.assertEqual(response.status_code, 409)
        self.assertNotIn(other.pk, self.uc._live_cache)

    def test_live_invalidation_after_commit_cannot_repopulate_cache(self):
        save = self.uc.repo.save_live_ports

        def change(*args, **kwargs):
            save(*args, **kwargs)
            self.configure("scope-B")

        with patch.object(self.uc.repo, "save_live_ports", side_effect=change), patch.object(
                self.uc.client, "poll_live", return_value=([], [])):
            with self.assertRaises(Conflict):
                self.uc.live_device(self.device.pk)
        self.assertNotIn(self.device.pk, self.uc._live_cache)

    def test_live_rejects_change_back_and_cross_worker_cache(self):
        from infrastructure.snmp.services import _build_use_cases

        reader = _build_use_cases()
        with patch.object(reader.client, "poll_live", return_value=([], [])) as poll:
            token = reader.live_device_page(self.device.pk, owner_id=1)["snapshot"]
            self.configure("scope-B")
            self.configure("scope-A")
            with self.assertRaises(Conflict):
                reader.live_device_page(self.device.pk, owner_id=1, snapshot=token)
            self.assertFalse(reader.live_device(self.device.pk)["cached"])
            self.assertEqual(poll.call_count, 2)

    def test_dad_poll_cannot_mix_old_counts_and_current_coverage(self):
        def publish(device, addr):
            token = self.uc.repo.begin_poll(device.pk, device.ip)
            row = dict(address=addr, if_index=1, interface="Ethernet1", state="up",
                       address_status="preferred", prefix_length=24)
            inventory = AddressInventory(device.ip, "", "ipAddressTable", (row,), (4, 6))
            self.uc.record_poll_result(device.pk, snapshot=SnmpSnapshot(ip_inventory=inventory),
                                       expected_ip=device.ip, poll_token=token)

        other = Device.objects.create(ip="192.0.2.46", name="lab2", device_type="cisco_ios")
        publish(self.device, "198.51.100.1")
        publish(other, "198.51.100.2")
        analysis_tick()
        self.assertEqual(self.uc.duplicate_counts(coverage=True)["risk"], 0)
        self.assertFalse(self.uc.duplicate_notices())
        publish(other, "198.51.100.1")
        self.assertEqual(self.uc.duplicate_ips()["priority"], 1)
        result = self.uc.duplicate_counts(coverage=True)
        self.assertEqual(result["risk"], 1)
        self.assertEqual(result["coverage"]["devices"], 2)
        self.assertEqual(self.uc.duplicate_notices()[0]["key"], "ip-duplicate-up")

    def test_dad_busy_has_no_zero_or_clean_notice(self):
        other = connection.copy()
        try:
            with other.cursor() as cur:
                cur.execute("SELECT pg_advisory_lock(%s)", [ANALYSIS_LOCK])
            result = self.client.get("/api/snmp/duplicate-counts?coverage=1", secure=True).json()
            self.assertEqual(result, {"state": "pending", "all": None, "risk": None})
            self.assertEqual(self.uc.duplicate_notices()[0]["key"], "ip-duplicate-status")
        finally:
            other.close()

    def test_dad_coverage_expires_even_without_writes(self):
        from datetime import timedelta
        row = dict(address="2001:db8::1", if_index=1, interface="Ethernet1", state="up")
        inventory = AddressInventory(self.device.ip, "", "ipAddressTable", (row,), (4, 6))
        self.uc.record_poll_result(self.device.pk, snapshot=SnmpSnapshot(ip_inventory=inventory),
                                   expected_ip=self.device.ip)
        analysis_tick()
        now = self.uc.clock()
        self.assertEqual(self.uc.repo.duplicate_counts(now-timedelta(hours=1), now,
                                                      coverage=True)["coverage"]["devices"], 1)
        self.assertEqual(self.uc.repo.duplicate_counts(now, now+timedelta(seconds=5),
                                                      coverage=True)["coverage"]["devices"], 0)

    def test_live_disable_and_ip_change_rejected_before_write(self):
        def change(target):
            Device.objects.filter(pk=self.device.pk).update(ip="192.0.2.91")
            return [], []

        with patch.object(self.uc.client, "poll_live", side_effect=change):
            with self.assertRaises(Conflict):
                self.uc.live_device(self.device.pk)
        self.uc.update_device_snmp(self.device.pk, {"enabled": False})
        with patch.object(self.uc.client, "poll_live", side_effect=AssertionError):
            with self.assertRaises(Conflict):
                self.uc.live_device(self.device.pk)

    def test_destination_search_validates_backup_once_even_on_miss(self):
        with CaptureQueriesContext(connection) as queries:
            data = self.client.post("/api/snmp/ip-search",
                                    {"q": "2001:db8::/64", "destinations_only": True, "page": 4},
                                    content_type="application/json", secure=True).json()
        self.assertEqual((data["count"], data["page"], data["rows"]), (0, 1, []))
        validations = [q["sql"] for q in queries if "backups_recoverypoint" in q["sql"]]
        self.assertEqual(len(validations), 1)


class RackDirectoryTests(TestCase):
    def setUp(self):
        self.client.force_login(User.objects.create(username="rack-operator", role="operator"))
        self.first, self.last = Rack.objects.bulk_create([Rack(name="A"), Rack(name="B")])
        self.devices = Device.objects.bulk_create([
            Device(ip=f"192.0.2.{i}", name=f"Lab-{i}", device_type="cisco_ios", password="secret-canary")
            for i in range(1, 24)])
        for rack, device in ((self.first, self.devices[0]), (self.last, self.devices[-1])):
            RackItem.objects.create(rack=rack, device=device, label=device.name, start_u=42)

    def get(self, view, **kwargs):
        return self.client.get("/api/racks", {"view": view, "page": 1, "size": 10, **kwargs}, secure=True)

    def test_elevation_selected_only_search_and_full_export(self):
        with patch("infrastructure.devices.queries.devices_by_id", side_effect=AssertionError):
            page = self.get("elevation", rack=self.first.pk).json()
            self.assertNotIn("devices", page)
            self.assertEqual([len(r["items"]) for r in page["racks"]], [1, 0])
            self.assertEqual(page["summary"]["items"], 2)
            matched = self.get("elevation", q="192.0.2.23", rack=self.first.pk).json()
            self.assertEqual(matched["selected"], self.last.pk)
            detail = self.client.get(f"/api/racks/{self.last.pk}", secure=True).json()
            self.assertEqual(matched["racks"][1]["items"], detail["items"])
            export = self.client.get("/api/racks?view=export", secure=True).json()
            self.assertEqual([r["items"][0]["label"] for r in export["racks"]], ["Lab-1", "Lab-23"])
            self.assertFalse(export["devices"])
        self.assertEqual(len(self.client.get("/api/racks", secure=True).json()["devices"]), 23)

    def test_directory_bounded_pinned_and_permissions(self):
        response = self.get("directory", page=2, pin=self.devices[-1].pk)
        self.assertNotContains(response, "secret-canary")
        page = response.json()
        self.assertEqual(page["pagination"]["total"], 23)
        self.assertEqual(len(page["devices"]), 11)
        self.assertTrue(page["devices"][-1]["mounted"])
        self.assertEqual(self.get("directory", q="Lab-23").json()["devices"][0]["id"], self.devices[-1].pk)
        self.assertEqual(self.get("directory", size=30000).status_code, 400)
        self.client.force_login(User.objects.create(username="rack-viewer", role="viewer"))
        self.assertEqual(self.get("directory").status_code, 403)
        self.assertEqual(self.get("elevation").status_code, 200)
        self.assertEqual(self.client.get(f"/api/racks/{self.first.pk}", secure=True).status_code, 200)
