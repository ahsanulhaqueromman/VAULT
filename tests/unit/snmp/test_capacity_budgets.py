"""Validate configurable MIB budgets and bounded wire time without network I/O."""
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from domain.shared.errors import OperationFailed
from domain.snmp import codec
from domain.snmp.entities import SnmpTarget
from infrastructure.snmp.client import UdpSnmpClient, _PollDeadlineSocket


class CapacityBudgets(unittest.TestCase):
    def test_device_deadline_blocks_wire_activity(self):
        fake = Mock()
        bounded = _PollDeadlineSocket(fake, 0)
        with self.assertRaises(OperationFailed):
            bounded.sendto(b"test", None)
        with self.assertRaises(TimeoutError):
            bounded.recvfrom(100)
        fake.sendto.assert_not_called()
        fake.recvfrom.assert_not_called()

    def test_configured_table_row_budget_not_unlimited(self):
        root = "1.3.6.1.2.1.2.2.1.3"
        target = SnmpTarget("192.0.2.8", 161)
        response = SimpleNamespace(error_status=0, varbinds=[
            (root + ".1", 6), (root + ".2", 6), (root + ".2", codec.END_OF_MIB),
        ])
        low = UdpSnmpClient(max_walk_rows=2)
        low._pdu_request = Mock(return_value=response)
        with self.assertRaises(OperationFailed):
            low._walk_columns(None, None, target.ip, target, (root,), repetitions=3)
        high = UdpSnmpClient(max_walk_rows=3)
        high._pdu_request = Mock(return_value=response)
        self.assertEqual(high._walk_columns(None, None, target.ip, target, (root,), repetitions=3),
                         {root: {"1": 6, "2": 6}})

    def test_ip_inventory_uses_configured_address_budget(self):
        client = UdpSnmpClient(address_walk_packets=512, address_walk_seconds=60)
        client._walk_columns = Mock(side_effect=OperationFailed("synthetic timeout"))
        target = SnmpTarget("192.0.2.8", 161)
        self.assertIsNone(client._poll_addresses(Mock(), None, target.ip, target, (object(),), 100))
        bounded = client._walk_columns.call_args.args[0]
        self.assertEqual(bounded.remaining, 512)
        self.assertGreater(bounded.deadline-time.monotonic(), 55)

    def test_budget_values_are_safety_clamped(self):
        client = UdpSnmpClient(max_walk_rows=1000000, address_walk_packets=1000000,
                               address_walk_seconds=1000000, poll_deadline_seconds=1000000)
        self.assertEqual((client.max_walk_rows, client.address_walk_packets,
                          client.address_walk_seconds, client.poll_deadline_seconds),
                         (50000, 4096, 120, 600))
