from datetime import timedelta
from unittest.mock import patch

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
