"""Exercise GETBULK walks, parsers and interface assembly without sending traffic."""
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from domain.shared.errors import OperationFailed
from domain.snmp import codec, mib
from domain.snmp.entities import SnmpTarget
from infrastructure.snmp.client import UdpSnmpClient, _OptionalTableSocket
from presentation.snmp.serializers import interface_json


class LiveTelemetryTests(unittest.TestCase):
    def setUp(self):
        self.client = UdpSnmpClient()
        self.target = SnmpTarget("192.0.2.8", 161)
        self.client._resolve_pinned = lambda host: host
        self.socket = Mock()
        self.client._open_socket = lambda *args: (self.socket, None)
        self.client._pdu_request = self.reply
        self.enterprise = 9
        self.tables = {
            mib.OID_IF_NAME: {"11": b"Eth11"},
            mib.OID_IF_TYPE: {"11": 6},
            mib.OID_IF_OPER_STATUS: {"11": 1},
            mib.OID_IF_ADMIN_STATUS: {"11": 1},
            mib.OID_IF_IN_ERRORS: {"11": 0},
            mib.OID_IF_OUT_ERRORS: {"11": 4294967295},
            mib.OID_IF_IN_DISCARDS: {"11": 14},
            mib.OID_IF_OUT_DISCARDS: {"11": 99},
            mib.OID_LLDP_LOC_PORT_ID: {"3": b"Eth11"},
            mib.OID_LLDP_REM_SYS_NAME: {"1.3.5": b"edge"},
            mib.OID_LLDP_REM_PORT_ID: {"1.3.5": b"Eth2"},
            mib.OID_LLDP_REM_MAN_ADDR_IF: {"1.3.5.1.4.192.0.2.9": 4},
            mib.OID_CDP_CACHE_DEVICE_ID: {"11.4": b"router"},
            mib.OID_CDP_CACHE_DEVICE_PORT: {"11.4": b"Gi0/1"},
            mib.OID_CDP_CACHE_ADDR: {"11.4": bytes([192, 0, 2, 12])},
            mib.OID_BRIDGE_PORT_IFINDEX: {"9": 11},
            mib.OID_Q_PVID: {"9": 10},
            mib.OID_Q_VLAN_EGRESS: {"0.10": b"\x00\x80", "0.20": b"\x00\x80"},
            mib.OID_Q_VLAN_UNTAGGED: {"0.10": b"\x00\x80", "0.20": b"\x00\x00"},
        }
        self.requested = []

    def reply(self, sock, addr, ip, target, tag, oids, **kwargs):
        if tag == codec.TAG_GET_REQUEST:
            values = [(mib.OID_SYS_OBJECT_ID, f"1.3.6.1.4.1.{self.enterprise}.1")]
        else:
            self.assertEqual(tag, codec.TAG_GETBULK_REQUEST)
            oid, = oids
            self.requested.append(oid)
            table = self.tables.get(oid, {})
            if isinstance(table, Exception):
                raise table
            values = [(oid + "." + suffix, value) for suffix, value in table.items()]
            values.append((oid, codec.END_OF_MIB))
        return SimpleNamespace(error_status=0, varbinds=values)

    def test_live_for_all_families_and_standard_fallback(self):
        for pen in (9, 2011, 2636, 14988, 12356, 3320, 37950, 6027, 25506, 30065, 11863, 99999):
            with self.subTest(pen=pen):
                self.enterprise = pen
                rows, neighbors = self.client.poll_live(self.target)
                row = interface_json(rows[0])
                self.assertEqual((row["in_errors"], row["out_errors"]), (0, 4294967295))
                self.assertEqual((row["in_discards"], row["out_discards"]), (14, 99))
                self.assertEqual((row["pvid"], row["tagged_vlans"], row["untagged_vlans"]), (10, (20,), (10,)))
                self.assertEqual((neighbors[0].local_port, neighbors[0].remote_ip), ("Eth11", "192.0.2.9"))
                self.assertEqual((neighbors[1].protocol, neighbors[1].local_port, neighbors[1].remote_ip),
                                 ("CDP", "Eth11", "192.0.2.12"))

    def test_optional_deadline_limits_wire_activity_even_within_one_walk(self):
        bounded = _OptionalTableSocket(self.socket, 100, deadline=0)
        with self.assertRaises(OperationFailed):
            bounded.sendto(b"fixture", None)
        with self.assertRaises(TimeoutError):
            bounded.recvfrom(1024)
        self.socket.sendto.assert_not_called()
        self.socket.recvfrom.assert_not_called()

    def test_optional_failures_do_not_fake_zero_or_untagged_membership(self):
        self.tables[mib.OID_IF_IN_ERRORS] = OperationFailed("timeout")
        self.tables[mib.OID_IF_OUT_ERRORS] = {"11": -1}
        self.tables[mib.OID_IF_OUT_DISCARDS] = {"11": 2**32}
        self.tables[mib.OID_Q_VLAN_UNTAGGED].pop("0.20")
        self.tables[mib.OID_LLDP_REM_SYS_NAME] = {}
        rows, neighbors = self.client.poll_live(self.target)
        row = rows[0]
        self.assertEqual((row.in_errors, row.out_errors, row.out_discards), (None, None, None))
        self.assertEqual((row.pvid, row.tagged_vlans, row.untagged_vlans), (10, None, None))
        self.assertEqual((neighbors[0].remote_device, neighbors[0].remote_port), ("Unknown", "Eth2"))

    def test_partial_inventory_never_replaces_directory_or_live_snapshot(self):
        self.tables[mib.OID_IF_TYPE]["12"] = 6
        self.tables[mib.OID_IF_NAME]["12"] = b"Eth12"
        snapshot = self.client.poll_inventory(self.target)
        self.assertEqual((snapshot.port_count, snapshot.ports_up, snapshot.ports_other), (2, 1, 1))
        self.assertFalse(snapshot.interfaces)
        self.assertNotIn(mib.OID_LLDP_REM_SYS_NAME, self.requested)
        self.assertNotIn(mib.OID_IF_IN_ERRORS, self.requested)
        with self.assertRaisesRegex(OperationFailed, "Incomplete IF-MIB"):
            self.client.poll_live(self.target)
        self.assertEqual(self.socket.close.call_count, 2)
