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
            # Real GETBULK results are repetition-major, with one lexicographic
            # successor per requested cursor. Mechanical fixture uses endOfMib
            # once a column is exhausted.
            self.requested.extend(oids)
            repetitions = kwargs.get("field2", 20)
            per_column = []
            for cursor in oids:
                root = next((r for r in self.tables if cursor == r or cursor.startswith(r+".")), cursor)
                table = self.tables.get(root, {})
                if isinstance(table, Exception):
                    raise table
                candidates = [(root+"."+suffix, value) for suffix, value in table.items()]
                candidates.sort(key=lambda pair: tuple(map(int,pair[0].split("."))))
                current = tuple(map(int,cursor.split(".")))
                rows = [pair for pair in candidates if tuple(map(int,pair[0].split("."))) > current]
                rows = rows[:repetitions]
                if len(rows) < repetitions:
                    rows += [(cursor, codec.END_OF_MIB)] * (repetitions-len(rows))
                per_column.append(rows)
            values = [row[i] for i in range(repetitions) for row in per_column]
        return SimpleNamespace(error_status=0, varbinds=values)

    def test_live_for_all_families_and_standard_fallback(self):
        for pen in (9, 2011, 2636, 14988, 12356, 3320, 37950, 6027, 25506, 30065, 11863, 99999):
            with self.subTest(pen=pen):
                self.enterprise = pen
                rows, neighbors = self.client.poll_live(self.target)
                row = interface_json(rows[0])
                self.assertEqual((row["in_errors"], row["out_errors"]), (None, None))
                self.assertEqual((row["in_discards"], row["out_discards"]), (None, None))
                self.assertEqual((row["pvid"], row["tagged_vlans"], row["untagged_vlans"]), (None, None, None))
                self.assertEqual(row["name"], "Eth11")
                self.assertEqual(row["oper_status"], "up")
                self.assertEqual(neighbors, [])
                self.assert_unused_roots_not_polled()

    def assert_unused_roots_not_polled(self):
        omitted = (mib.OID_IF_IN_ERRORS, mib.OID_IF_OUT_ERRORS,
                   mib.OID_IF_IN_DISCARDS, mib.OID_IF_OUT_DISCARDS,
                   mib.OID_BRIDGE_PORT_IFINDEX, mib.OID_Q_PVID,
                   mib.OID_Q_VLAN_EGRESS, mib.OID_Q_VLAN_UNTAGGED,
                   mib.OID_LLDP_LOC_PORT_ID, mib.OID_LLDP_REM_SYS_NAME,
                   mib.OID_LLDP_REM_PORT_ID, mib.OID_LLDP_REM_MAN_ADDR_IF,
                   mib.OID_CDP_CACHE_DEVICE_ID, mib.OID_CDP_CACHE_DEVICE_PORT,
                   mib.OID_CDP_CACHE_ADDR)
        for root in omitted:
            self.assertFalse(any(oid == root or oid.startswith(root + ".")
                                 for oid in self.requested), root)

    def test_multi_column_core_walk_reduces_wire_requests_without_losing_rows(self):
        roots = [mib.OID_IF_TYPE, mib.OID_IF_ADMIN_STATUS, mib.OID_IF_OPER_STATUS]
        for root in roots:
            self.tables[root] = {str(idx): (idx % 3) + 1 for idx in range(1, 65)}
        calls = []
        reply = self.client._pdu_request
        def counted(*args, **kwargs):
            calls.append(tuple(args[5]))
            return reply(*args, **kwargs)
        self.client._pdu_request = counted
        expected = {root:self.client._safe_walk(self.socket,None,self.target.ip,self.target,root) for root in roots}
        single = len(calls)
        calls.clear()
        actual = self.client._safe_walk_columns(self.socket,None,self.target.ip,self.target,roots,12)
        self.assertEqual(actual,expected)
        self.assertEqual(len(actual[roots[0]]),64)
        self.assertLess(len(calls),single)
        self.assertTrue(all(len(oids)==3 for oids in calls))

    def test_64_physical_ports_and_logical_rows_keep_exact_counts(self):
        from domain.snmp.live_pages import physical_counts
        keys = [str(i) for i in range(1, 139)]
        self.tables[mib.OID_IF_NAME] = {
            k: (f"Gi0/{k}" if int(k) <= 64 else f"Vlan{k}").encode() for k in keys}
        self.tables[mib.OID_IF_DESCR] = self.tables[mib.OID_IF_NAME].copy()
        self.tables[mib.OID_IF_ALIAS] = {k: b"fixture" for k in keys}
        self.tables[mib.OID_IF_TYPE] = {k: 6 if int(k) <= 64 else 136 for k in keys}
        self.tables[mib.OID_IF_ADMIN_STATUS] = {k: 1 if int(k) <= 19 else 2 for k in keys}
        self.tables[mib.OID_IF_OPER_STATUS] = {k: 1 if int(k) <= 11 else 2 for k in keys}
        self.tables[mib.OID_IF_MTU] = {k: 1500 for k in keys}
        self.tables[mib.OID_IF_SPEED] = {k: 1000000000 for k in keys}
        self.tables[mib.OID_IF_HIGH_SPEED] = {k: 1000 for k in keys}
        self.tables[mib.OID_IF_PHYS_ADDR] = {k: bytes.fromhex("001122334455") for k in keys}
        for root in (mib.OID_IF_IN_ERRORS, mib.OID_IF_OUT_ERRORS,
                     mib.OID_IF_IN_DISCARDS, mib.OID_IF_OUT_DISCARDS):
            self.tables[root] = {k: int(k) for k in keys}
        calls = []
        original_reply = self.client._pdu_request
        def counted(*args, **kwargs):
            calls.append(tuple(args[5]))
            return original_reply(*args, **kwargs)
        self.client._pdu_request = counted
        batched, neighbors = self.client.poll_live(self.target)
        batched_requests = len(calls)
        self.assertEqual(len(batched), 138)
        self.assertEqual(physical_counts(batched), (64, 11, 45))
        self.assertEqual(neighbors, [])
        self.assert_unused_roots_not_polled()
        self.assertTrue(any(len(oids) > 1 for oids in calls))
        calls.clear()
        self.client._safe_walk_columns = lambda sock, addr, ip, target, roots, repetitions=12: {
            root: self.client._safe_walk(sock, addr, ip, target, root) for root in roots}
        serial, _ = self.client.poll_live(self.target)
        self.assertEqual(serial, batched)
        self.assertLess(batched_requests, len(calls))

    def test_batch_error_falls_back_to_individual_columns(self):
        roots = [mib.OID_IF_TYPE, mib.OID_IF_OPER_STATUS, mib.OID_IF_NAME]
        original = self.client._pdu_request
        requests = []
        def reject_batch(*args, **kwargs):
            requests.append(tuple(args[5]))
            if len(args[5]) > 1:
                return SimpleNamespace(error_status=1, varbinds=[])
            return original(*args, **kwargs)
        self.client._pdu_request = reject_batch
        result = self.client._safe_walk_columns(self.socket,None,self.target.ip,self.target,roots)
        self.assertEqual(result,{root:self.tables[root] for root in roots})
        self.assertEqual(requests[0],tuple(roots))
        self.assertTrue(all(len(oids)==1 for oids in requests[1:]))
        requests.clear()
        self.assertEqual(self.client._safe_walk_columns(self.socket,None,self.target.ip,self.target,roots),result)
        self.assertTrue(all(len(oids)==1 for oids in requests))

    def test_partial_multi_column_response_retries_strict_individual_walks(self):
        roots = [mib.OID_IF_TYPE, mib.OID_IF_OPER_STATUS, mib.OID_IF_NAME]
        original = self.client._pdu_request
        def malformed(*args, **kwargs):
            if len(args[5]) > 1:
                return SimpleNamespace(error_status=0, varbinds=[(roots[0]+".11",6)])
            return original(*args, **kwargs)
        self.client._pdu_request = malformed
        self.assertEqual(self.client._safe_walk_columns(self.socket,None,self.target.ip,self.target,roots),
                         {root:self.tables[root] for root in roots})

    def test_optional_deadline_limits_wire_activity_even_within_one_walk(self):
        bounded = _OptionalTableSocket(self.socket, 100, deadline=0)
        with self.assertRaises(OperationFailed):
            bounded.sendto(b"fixture", None)
        with self.assertRaises(TimeoutError):
            bounded.recvfrom(1024)
        self.socket.sendto.assert_not_called()
        self.socket.recvfrom.assert_not_called()

    def test_unused_tables_do_not_delay_or_fail_live_inventory(self):
        for root in (mib.OID_IF_IN_ERRORS, mib.OID_IF_OUT_ERRORS,
                     mib.OID_IF_IN_DISCARDS, mib.OID_IF_OUT_DISCARDS,
                     mib.OID_BRIDGE_PORT_IFINDEX, mib.OID_Q_PVID,
                     mib.OID_Q_VLAN_EGRESS, mib.OID_Q_VLAN_UNTAGGED,
                     mib.OID_LLDP_REM_SYS_NAME, mib.OID_CDP_CACHE_DEVICE_ID):
            self.tables[root] = OperationFailed("unsupported table timeout")
        rows, neighbors = self.client.poll_live(self.target)
        row = rows[0]
        self.assertEqual((row.in_errors, row.out_errors, row.out_discards), (None, None, None))
        self.assertEqual((row.pvid, row.tagged_vlans, row.untagged_vlans), (None, None, None))
        self.assertEqual(neighbors, [])
        self.assertEqual(row.oper_status, "up")
        self.assert_unused_roots_not_polled()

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
