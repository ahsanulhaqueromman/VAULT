"""Device Inventory on the server: search, filter chips, sort and paging give what the browser used to work out."""
import unittest
from datetime import datetime, timezone

from application.devices.use_cases import DeviceUseCases
from domain.devices.entities import Device
from domain.devices.rules import inventory_page
from tests.unit.devices.fakes import FakeBox, FakeRepo


def dev(i, ip, name="", status="SUCCESS", user="admin", kind="cisco_ios", run=None):
    return Device(id=i, ip=ip, name=name, last_status=status, username=user, device_type=kind, last_run=run)


DEVICES = [   # IP order, as list_by_ip gives them
    dev(1, "10.0.0.1", "core-1", run=datetime(2026, 12, 1, tzinfo=timezone.utc)),
    dev(2, "10.0.0.2", "", status="FAILED"),
    dev(3, "10.0.0.10", "Access-3", kind="huawei", run=datetime(2026, 12, 3, tzinfo=timezone.utc)),
    dev(4, "10.0.0.20", "edge-4", status="FAILED", user="noc"),
    dev(5, "10.0.1.1", "dist-5", kind="mikrotik_routeros", run=datetime(2026, 12, 2, tzinfo=timezone.utc)),
]
PING = {"1": {"up": True, "ms": 3.0}, "2": {"up": False, "ms": None}, "3": {"up": True, "ms": 1.0},
        "5": {"up": True, "ms": None}}
ids = lambda page: [d.id for d in page["rows"]]


class InventoryPageTests(unittest.TestCase):
    def test_priority_failed_oldest_first_then_newest_added(self):
        self.assertEqual(ids(inventory_page(DEVICES, PING, size=10)), [2, 4, 5, 3, 1])

    def test_counts_are_for_the_whole_inventory(self):
        page = inventory_page(DEVICES, PING, q="core")
        self.assertEqual(page["counts"], {"all": 5, "failed": 2, "online": 3, "offline": 1})
        self.assertEqual(page["total"], 1)

    def test_no_ping_sweep_yet(self):
        page = inventory_page(DEVICES, {}, flt="online")
        self.assertEqual((page["rows"], page["ping"], page["counts"]["online"], page["counts"]["offline"]),
                         ([], {}, None, None))

    def test_page_returns_cached_ping_for_visible_rows_only(self):
        many = DEVICES + [dev(i, f"10.0.2.{i}") for i in range(6, 13)]
        ping = {**PING, "11": {"up": False, "ms": None}}
        page = inventory_page(many, ping, sort="ip", page=1, size=10)
        self.assertEqual([d.id for d in page["rows"]], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
        self.assertEqual(page["ping"], {
            "1": {"up": True, "ms": 3.0},
            "2": {"up": False, "ms": None},
            "3": {"up": True, "ms": 1.0},
            "5": {"up": True, "ms": None},
        })
        page2 = inventory_page(many, ping, sort="ip", page=2, size=10)
        self.assertEqual([d.id for d in page2["rows"]], [11, 12])
        self.assertEqual(page2["ping"], {"11": {"up": False, "ms": None}})

    def test_filters(self):
        self.assertEqual(ids(inventory_page(DEVICES, PING, flt="online", sort="ip")), [1, 3, 5])
        self.assertEqual(ids(inventory_page(DEVICES, PING, flt="offline")), [2])        # 4 was never pinged
        self.assertEqual(ids(inventory_page(DEVICES, PING, flt="failed", sort="ip")), [2, 4])

    def test_search_name_ip_vendor_label_and_user(self):
        self.assertEqual(ids(inventory_page(DEVICES, PING, q="ACCESS")), [3])
        self.assertEqual(ids(inventory_page(DEVICES, PING, q="10.0.1.")), [5])
        self.assertEqual(ids(inventory_page(DEVICES, PING, q="mikrotik routeros")), [5])
        self.assertEqual(ids(inventory_page(DEVICES, PING, q="noc")), [4])

    def test_sorts_and_direction(self):
        self.assertEqual(ids(inventory_page(DEVICES, PING, sort="name")), [3, 1, 5, 4, 2])     # no name last
        self.assertEqual(ids(inventory_page(DEVICES, PING, sort="ip", direction=-1)), [5, 4, 3, 2, 1])
        self.assertEqual(ids(inventory_page(DEVICES, PING, sort="ping")), [4, 2, 5, 3, 1])     # unknown, down, ms
        self.assertEqual(ids(inventory_page(DEVICES, PING, sort="when", direction=-1)), [3, 5, 1, 2, 4])
        self.assertEqual(ids(inventory_page(DEVICES, PING, sort="status")), [2, 4, 1, 3, 5])   # ties keep IP order

    def test_paging_and_bad_input(self):
        many = [dev(i, f"10.1.0.{i}") for i in range(1, 24)]
        page = inventory_page(many, None, sort="ip", page=3, size=10)
        self.assertEqual((ids(page), page["page"], page["pages"], page["total"]), ([21, 22, 23], 3, 3, 23))
        page = inventory_page(many, None, sort="nope", flt="nope", page="x", size=7, direction=5)
        self.assertEqual((page["page"], page["size"], len(page["rows"])), (1, 10, 10))
        self.assertEqual(inventory_page(many, None, page=99, size=50)["page"], 1)

    def test_use_case_reads_the_monitor_sweep(self):
        class Pings:
            def latest(self):
                return {"1": {"up": True, "ms": 2.0}}
        uc = DeviceUseCases(FakeRepo([Device(ip="10.0.0.2", device_type="cisco_ios"),
                                      Device(ip="10.0.0.1", device_type="cisco_ios")]), FakeBox(), None, Pings())
        page = uc.inventory_page(flt="online")
        self.assertEqual(([d.ip for d in page["rows"]], page["counts"]["online"]), (["10.0.0.2"], 1))
        self.assertIsNone(DeviceUseCases(FakeRepo(), FakeBox(), None).inventory_page()["counts"]["online"])


if __name__ == "__main__":
    unittest.main()
