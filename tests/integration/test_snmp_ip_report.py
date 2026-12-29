from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.core.management import get_commands
from django.test import TestCase
from django.utils import timezone

from config import container
from domain.snmp.entities import SnmpSnapshot
from domain.snmp.ip_inventory import AddressInventory
from infrastructure.accounts.models import User
from infrastructure.devices.models import Device
from infrastructure.snmp.models import DeviceSnmp, SnmpAddress


class SnmpReportTests(TestCase):
    url = "/api/snmp/duplicate-ips"

    def setUp(self):
        self.client.force_login(User.objects.create(username="ip-reader", role="operator"))

    def test_saved_configurations_are_only_available_to_file_search(self):
        for path in ("search", "suggestions", "duplicates"):
            request = self.client.get if path == "duplicates" else self.client.post
            self.assertEqual(request(f"/api/config-ip-{path}", secure=True).status_code, 404)
        for command in ("build_ip_index", "build_ip_suggestions", "build_duplicate_audit"):
            self.assertNotIn(command, get_commands())

        with TemporaryDirectory() as folder, self.settings(BACKUP_DIR=Path(folder)):
            for name in ("Core", "Edge"):
                device = Path(folder) / name
                device.mkdir()
                (device / "config.txt").write_text("interface Vlan20\n ip address 192.0.2.42 255.255.255.0\n")
            result = self.client.post("/api/config-search", {"q": "192.0.2.42"},
                                      content_type="application/json", secure=True)
            self.assertEqual(result.json()["matched"], 2)
            self.assertEqual(self.search("192.0.2.42")["count"], 0)
            self.assertEqual(self.search("192.0.2", suggest=True)["ips"], [])
            self.assertEqual(self.report()["total"], 0)

    def test_ip_search_is_an_operator_page_separate_from_backups(self):
        page = self.client.get("/ip-search", secure=True)
        self.assertContains(page, 'data-tab="ip-search"')
        self.assertContains(page, 'id="ipSearchForm"')
        self.assertContains(page, 'id="snmpDuplicates"')
        self.assertNotContains(page, 'id="ipDuplicatePanel"')
        backups = self.client.get("/backups", secure=True)
        self.assertContains(backups, 'href="/ip-search"')
        self.assertNotContains(backups, 'id="ipSearchForm"')
        self.client.force_login(User.objects.create(username="ip-viewer", role="viewer"))
        self.assertNotContains(self.client.get("/dashboard", secure=True), 'href="/ip-search"')
        self.assertEqual(self.client.get("/ip-search", secure=True).status_code, 403)

    def save(self, number, address="10.1.1.1", state="up", context="", agent=None):
        ip = f"192.0.2.{number}"
        device, _ = Device.objects.get_or_create(ip=ip, defaults={"name":f"Router-{number}", "device_type":"cisco_ios"})
        row = dict(address=address, if_index=123, interface="Port-channel10", description=f"Uplink-{number}",
                   state=state, aggregate="Port-channel10", member_count=2,
                   members=[{"name":"Gi0/1", "state":"up", "lacp":"forwarding"},
                            {"name":"Gi0/2", "state":"up", "lacp":"forwarding"}])
        snap = SnmpSnapshot(ip_inventory=AddressInventory(agent or ip, context, "ipAddressTable", (row,)))
        container.snmp().record_poll_result(device.pk, snapshot=snap, expected_ip=ip)
        return device

    def report(self, **params):
        with patch("infrastructure.snmp.client.UdpSnmpClient.poll_inventory", side_effect=AssertionError):
            response = self.client.get(self.url, params, secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("no-store", response["Cache-Control"])
        return response.json()

    def test_across_devices_search_preserves_peers_and_filters(self):
        self.save(1, state="down")
        self.save(2)
        self.save(3, "2001:db8::20")
        self.save(4, "2001:db8::20")
        report = self.report()
        self.assertEqual((report["total"], report["priority"]), (2, 1))
        self.assertEqual(report["groups"][0]["address"], "2001:db8::20")
        self.assertEqual(self.report(tier="up")["groups"], report["groups"][:1])
        self.assertEqual(self.report(tier="other")["groups"], report["groups"][1:])
        group = self.report(q="uplink-1")["groups"][0]
        self.assertEqual(group["count"], 2)
        self.assertEqual([m["state"] for m in group["members"]], ["up", "down"])
        self.assertEqual(len(group["members"][0]["members"]), 2)
        self.assertEqual(self.report(q="missing")["groups"], [])

    def test_no_false_pairs_or_stale_results(self):
        first = self.save(1)
        self.assertEqual(self.report()["total"], 0)
        self.save(2, context="tenant")
        self.assertEqual(self.report()["total"], 0)
        self.save(2, agent=first.ip)
        self.assertEqual(self.report()["total"], 0)
        other = self.save(2)
        self.assertEqual(self.report()["total"], 1)
        DeviceSnmp.objects.filter(device=other).update(enabled=False)
        self.assertEqual(self.report()["total"], 0)
        DeviceSnmp.objects.filter(device=other).update(enabled=True)
        old = timezone.now()-timedelta(days=1)
        DeviceSnmp.objects.filter(device=other).update(last_poll_at=old)
        SnmpAddress.objects.filter(device=other).update(polled_at=old)
        self.assertEqual(self.report()["total"], 0)
        self.save(2)
        container.snmp().record_poll_result(first.pk, error="timeout", expected_ip=first.ip)
        self.assertFalse(SnmpAddress.objects.filter(device=first).exists())
        self.assertEqual(self.report()["total"], 0)
        self.save(1)
        container.snmp().record_poll_result(first.pk, snapshot=SnmpSnapshot(), expected_ip=first.ip)
        self.assertEqual(self.report()["total"], 0)

    def test_member_paging_and_access(self):
        for n in range(1, 13):
            self.save(n)
        result = self.report()["groups"][0]
        self.assertEqual(len(result["members"]), 10)
        detail = self.report(group=result["members"][0]["id"], page=2)
        self.assertEqual(len(detail["groups"][0]["members"]), 2)
        self.assertEqual(self.client.get(self.url, {"tier":"bad"}, secure=True).status_code, 400)
        self.client.force_login(User.objects.create(username="viewer", role="viewer"))
        self.assertEqual(self.client.get(self.url, secure=True).status_code, 403)

    def search(self, q, **options):
        with patch("infrastructure.snmp.client.UdpSnmpClient.poll_inventory", side_effect=AssertionError):
            response = self.client.post("/api/snmp/ip-search", {"q":q, **options},
                                        content_type="application/json", secure=True)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertIn("no-store", response["Cache-Control"])
        return response.json()

    def test_search_single_address_cidr_and_partial_queries(self):
        first = self.save(1, "198.51.100.25", "down")
        second = self.save(2, "198.51.100.25")
        SnmpAddress.objects.filter(device=second).update(prefix_length=30)
        self.save(3, "198.51.100.26")
        self.save(4, "198.51.100.29")
        self.save(5, "2001:db8::a")
        data = self.search("198.51.100.25")
        self.assertEqual((data["interfaces"], data["devices"], data["count"]), (2, 2, 2))
        self.assertEqual([r["device_id"] for r in data["rows"]], [second.pk, first.pk])
        self.assertEqual([r["prefix_length"] for r in data["rows"]], [30, None])
        self.assertEqual(self.search("198.51.100.25/30")["count"], 3)
        self.assertEqual(self.search("198.51.100.")["count"], 4)
        self.assertEqual(self.search(".100.26")["count"], 1)
        self.assertEqual(self.search("2001:0db8::000a")["count"], 1)
        self.assertEqual(self.search("2001:db8::/64")["count"], 1)
        self.assertEqual(self.search("::/0")["count"], 1)
        self.assertEqual(self.search("2001:db8:")["count"], 1)
        self.assertEqual(self.search("2001:0db8", suggest=True)["ips"], ["2001:db8::a"])
        self.assertEqual(self.search("2001:db8:1::/64")["count"], 0)
        self.assertEqual(self.search("198.51.", suggest=True)["ips"],
                         ["198.51.100.25", "198.51.100.26", "198.51.100.29"])
        DeviceSnmp.objects.filter(device=first).update(enabled=False)
        self.assertEqual(self.search("198.51.100.25")["count"], 1)

    def test_link_local_ipv6_only_appears_in_search(self):
        self.save(1, "fe80::1")
        self.save(2, "fe80::1")
        self.assertEqual(self.search("fe80::/10")["devices"], 2)
        self.assertEqual(self.report()["total"], 0)

    def test_search_pagination_validation_and_visibility(self):
        for n in range(1, 13):
            self.save(n, state="up" if n>10 else "down")
        self.assertEqual([r["state"] for r in self.search("10.1.1.1")["rows"][:2]], ["up", "up"])
        self.assertEqual(len(self.search("10.1.1.1", page=2)["rows"]), 2)
        def post(data):
            return self.client.post("/api/snmp/ip-search", data, content_type="application/json", secure=True)
        for data in ({"q":"999.2.3.4"}, {"q":"10.0.0.1/34"}, {"q":"::1","size":101}, {"q":"::1","page":0}):
            self.assertEqual(post(data).status_code, 400)
        self.client.force_login(User.objects.create(username="viewer", role="viewer"))
        self.assertEqual(post({"q":"10.1.1.1"}).status_code, 403)
