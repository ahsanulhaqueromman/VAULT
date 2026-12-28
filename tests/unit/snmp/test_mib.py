"""Unit tests for SNMP MIB parsers (domain/snmp/mib.py)."""
import unittest

from domain.snmp import mib


class MibParserTests(unittest.TestCase):
    def test_huawei_stack_member_id_and_role_tables(self):
        self.assertEqual(mib.parse_huawei_stack_members({"0": 1, "1": 2}), {"0": "Master", "1": "Standby"})
        self.assertEqual(mib.parse_huawei_stack_members({"12": 2, "13": 1}, {"12": 0, "13": 1}),
                         {"0": "Standby", "1": "Master"})
        for roles, ids in [
            ({}, None), ({"0": 3}, None), ({"0": 1, "1": 1}, None), ({"0": 1, "1": 4}, None),
            ({"0": 1, "1": 2}, {"0": 0}), ({"0": 1, "1": 2}, {"0": 0, "1": 0}),
            ({"0.1": 1}, None), ({"0": 1, "17": 2}, None),
        ]:
            self.assertIsNone(mib.parse_huawei_stack_members(roles, ids))
        self.assertTrue(mib.is_huawei_s5735("Huawei S5735 Routing Switch"))
        self.assertTrue(mib.is_huawei_s5735("S5735-L48P4XE-A-V2"))
        self.assertFalse(mib.is_huawei_s5735("Huawei NE40E"))

    def test_stack_walk_rejects_partial_or_ambiguous_completion(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from domain.shared.errors import OperationFailed
        from domain.snmp import codec
        from infrastructure.snmp.client import UdpSnmpClient

        client = UdpSnmpClient()
        root = mib.OID_HW_STACK_ROLE
        def response(rows, err=0):
            return SimpleNamespace(varbinds=rows, error_status=err)
        first = response([(root + ".0", 1)])
        out = response([("1.3.6.1.4.1.2011.5.25.183.1.25.1.4.0", b"other-column")])
        client._pdu_request = Mock(side_effect=[first, out])
        self.assertEqual(client._walk(None, None, "", None, root, strict=True), {"0": 1})
        for tail in [response([]), response([(root + ".0", 1)]), response([(root + ".1", codec.NO_SUCH)]),
                     response([("1.3.6.1.2.1.1.1.0", b"lower-oid")])]:
            with self.subTest(tail=tail):
                client._pdu_request = Mock(side_effect=[first, tail])
                with self.assertRaises(OperationFailed):
                    client._walk(None, None, "", None, root, strict=True)
        client._pdu_request = Mock(side_effect=[first, response([], 5), response([], 5)])
        with self.assertRaises(OperationFailed):
            client._walk(None, None, "", None, root, strict=True)
        client._pdu_request = Mock(return_value=first)
        with self.assertRaises(OperationFailed):
            client._walk(None, None, "", None, root, max_rows=1, strict=True)
        # A role table absent from this firmware can end cleanly without any rows.
        client._pdu_request = Mock(return_value=out)
        self.assertEqual(client._walk(None, None, "", None, root, strict=True), {})

    def test_stack_discovery_tries_other_documented_table_after_invalid_modern(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from domain.shared.errors import OperationFailed
        from infrastructure.snmp.client import UdpSnmpClient

        client = UdpSnmpClient()
        both = {"0": 1, "1": 2}
        expected = ({"0": "Master", "1": "Standby"}, "legacy")
        cases = [
            ({}, both),
            (OperationFailed("timeout"), both),
            (both, {"0": 0}, both),  # modern role table without complete current IDs
            (both, {}, both),
            (both, OperationFailed("partial ID walk"), both),
            ({"0": 255}, {"0": 0}, both),  # malformed/unsupported modern roles
        ]
        for responses in cases:
            with self.subTest(responses=responses):
                client._walk = Mock(side_effect=responses)
                self.assertEqual(client._poll_huawei_stack(None, None, "", SimpleNamespace()), expected)
                self.assertEqual(client._walk.call_args_list[-1].args[-1], mib.OID_HW_STACK_LEGACY_ROLE)
                self.assertTrue(all(call.kwargs["strict"] for call in client._walk.call_args_list))

        client._walk = Mock(side_effect=[{"10": 1, "11": 2}, {"10": 0, "11": 1}])
        self.assertEqual(client._poll_huawei_stack(None, None, "", SimpleNamespace()),
                         ({"0": "Master", "1": "Standby"}, "modern"))
        self.assertEqual(client._walk.call_count, 2)
        client._walk = Mock(side_effect=OperationFailed("timeout"))
        self.assertEqual(client._poll_huawei_stack(None, None, "", SimpleNamespace()), (None, ""))
        self.assertEqual(client._walk.call_count, 3)  # final documented CSS identity read

    def test_css_frame_ids_are_visibility_only_and_require_consistent_instance_values(self):
        self.assertEqual(mib.parse_huawei_css_frame_ids({"1": 1, "2": 2}), {"1": "", "2": ""})
        for rows in [
            {}, {"1": 1, "2": 1}, {"1": 2, "2": 1}, {"1": b"1"}, {"1": True},
            {"0": 0}, {"256": 256}, {"01": 1}, {"1.1": 1}, {"1": 1, "2": None},
        ]:
            with self.subTest(rows=rows):
                self.assertIsNone(mib.parse_huawei_css_frame_ids(rows))

    def test_css_frame_discovery_uses_strict_walk_only_and_pins_its_source(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from domain.shared.errors import OperationFailed
        from infrastructure.snmp.client import UdpSnmpClient

        client = UdpSnmpClient()
        observed = {"1": 1, "2": 2}
        # Physical S5735 fixture: modern empty, legacy timeout, strict CSS
        # current frame IDs are available, but no role data.
        client._walk = Mock(side_effect=[{}, OperationFailed("timeout"), observed])
        self.assertEqual(client._poll_huawei_stack(None, None, "", SimpleNamespace()),
                         ({"1": "", "2": ""}, "css-presence"))
        self.assertEqual([call.args[-1] for call in client._walk.call_args_list],
                         [mib.OID_HW_STACK_ROLE, mib.OID_HW_STACK_LEGACY_ROLE, mib.OID_HW_CSS_FRAME_ID])
        self.assertTrue(all(call.kwargs["strict"] for call in client._walk.call_args_list))
        # A trustworthy role source wins even if it contains one member.
        client._walk = Mock(side_effect=[{}, {"1": 1}])
        self.assertEqual(client._poll_huawei_stack(None, None, "", SimpleNamespace()),
                         ({"1": "Master"}, "legacy"))
        self.assertEqual(client._walk.call_count, 2)
        for response, expected in [
            (observed, ({"1": "", "2": ""}, "css-presence")),
            ({"1": 1}, ({"1": ""}, "css-presence")),
            ({}, (None, "")),
            ({"1": 1, "2": 1}, (None, "")),
            (OperationFailed("partial walk"), (None, "")),
        ]:
            with self.subTest(response=response):
                client._walk = Mock(side_effect=[response, {"1": 1, "2": 2}])
                self.assertEqual(client._poll_huawei_stack(None, None, "", SimpleNamespace(stack_table="css-presence")), expected)
                self.assertEqual(client._walk.call_count, 1)
                self.assertEqual(client._walk.call_args.args[-1], mib.OID_HW_CSS_FRAME_ID)

    def test_css_complete_walk_and_partial_no_such_do_not_infer_absence(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from domain.snmp import codec
        from infrastructure.snmp.client import UdpSnmpClient

        client = UdpSnmpClient()
        root = mib.OID_HW_CSS_FRAME_ID
        next_column = root.rsplit(".", 1)[0] + ".2.1"
        def response(rows):
            return SimpleNamespace(varbinds=rows, error_status=0)
        client._pdu_request = Mock(return_value=response([
            (root + ".1", 1), (root + ".2", 2), (next_column, 1)]))
        self.assertEqual(client._poll_huawei_css_presence(None, None, "", None), ({"1": "", "2": ""}, "css-presence"))
        client._pdu_request = Mock(return_value=response([
            (root + ".1", 1), (root + ".2", codec.NO_SUCH)]))
        self.assertEqual(client._poll_huawei_css_presence(None, None, "", None), (None, ""))

    def test_learned_stack_never_switches_table_on_empty_error_or_incomplete_data(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from domain.shared.errors import OperationFailed
        from infrastructure.snmp.client import UdpSnmpClient

        client = UdpSnmpClient()
        both = {"0": 1, "1": 2}
        scenarios = [
            ("modern", ({},), 1),
            ("modern", (OperationFailed("timeout"),), 1),
            ("modern", (both, {"0": 0}), 2),
            ("modern", (both, OperationFailed("partial ID walk")), 2),
            ("legacy", ({},), 1),
            ("legacy", (OperationFailed("timeout"),), 1),
            ("legacy", ({"0": 255},), 1),
        ]
        for table, responses, count in scenarios:
            with self.subTest(table=table, responses=responses):
                # A valid alternate table must never be consulted when the
                # chosen source of an existing member baseline is unavailable.
                client._walk = Mock(side_effect=[*responses, {"0": 1}])
                self.assertEqual(client._poll_huawei_stack(None, None, "", SimpleNamespace(stack_table=table)),
                                 (None, ""))
                self.assertEqual(client._walk.call_count, count)
        client._walk = Mock(return_value={"0": 1})
        self.assertEqual(client._poll_huawei_stack(None, None, "", SimpleNamespace(stack_table="legacy")),
                         ({"0": "Master"}, "legacy"))
        self.assertEqual(client._walk.call_count, 1)
        client._walk = Mock(side_effect=[{"9": 1}, {"9": 0}])
        self.assertEqual(client._poll_huawei_stack(None, None, "", SimpleNamespace(stack_table="modern")),
                         ({"0": "Master"}, "modern"))
        self.assertEqual(client._walk.call_count, 2)

    def test_stack_discovery_singleton_considers_only_consistent_alternate_members(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from domain.shared.errors import OperationFailed
        from infrastructure.snmp.client import UdpSnmpClient

        client = UdpSnmpClient()
        cases = [
            ({"0": 1, "1": 2}, ({"0": "Master", "1": "Standby"}, "legacy")),
            ({"0": 1}, ({"0": "Master"}, "modern")),
            ({"5": 1, "1": 2}, (None, "")),  # member ID disagreement
            ({"1": 1, "0": 2}, (None, "")),  # role disagreement
            ({}, ({"0": "Master"}, "modern")),
            (OperationFailed("unavailable"), ({"0": "Master"}, "modern")),
        ]
        for alternate, expected in cases:
            with self.subTest(alternate=alternate):
                client._walk = Mock(side_effect=[{"10": 1}, {"10": 0}, alternate])
                self.assertEqual(client._poll_huawei_stack(None, None, "", SimpleNamespace()), expected)
                self.assertEqual(client._walk.call_count, 3)

    def test_inventory_probes_stack_only_on_huawei_s5735(self):
        from unittest.mock import MagicMock, Mock
        from domain.snmp.entities import SnmpTarget
        from infrastructure.snmp.client import UdpSnmpClient

        client = UdpSnmpClient()
        client._resolve_pinned = lambda host: "192.0.2.1"
        client._open_socket = lambda *args: (MagicMock(), None)
        client._safe_walk = Mock(return_value={})
        client._safe_get = Mock(return_value={})
        client._poll_huawei_stack = Mock(return_value=({"0": "Master", "1": "Standby"}, "legacy"))
        client._poll_cpu = Mock(return_value=None)
        client._poll_temperature = Mock(return_value=(None, "", None))
        client._poll_psu = Mock(return_value=(0, 0, "", False))
        client._poll_slots = Mock(return_value=(0, 0, ""))
        def poll(descr, sysoid, hint=False):
            client._get = Mock(return_value={mib.OID_SYS_DESCR: descr.encode(),
                                            mib.OID_SYS_OBJECT_ID: sysoid.encode()})
            return client.poll_inventory(SnmpTarget(ip="192.0.2.1", port=161, stack_hint=hint), include_static=False)
        for descr, sysoid in [("Huawei NE40E", "1.3.6.1.4.1.2011.2.1"),
                              ("Cisco Catalyst", "1.3.6.1.4.1.9.1")]:
            self.assertFalse(poll(descr, sysoid).stack_checked)
        client._poll_huawei_stack.assert_not_called()
        snap = poll("Huawei S5735-L48P4XE-A-V2", "1.3.6.1.4.1.2011.2.1")
        self.assertTrue(snap.stack_checked)
        self.assertEqual(snap.stack_members, {"0": "Master", "1": "Standby"})
        self.assertEqual(snap.stack_table, "legacy")
        self.assertTrue(poll("Huawei VRP", "1.3.6.1.4.1.2011.2.1", hint=True).stack_checked)
        self.assertFalse(poll("Cisco Catalyst", "1.3.6.1.4.1.9.1", hint=True).stack_checked)
        self.assertEqual(client._poll_huawei_stack.call_count, 2)

    def test_extract_entity_chassis_prefers_class_3(self):
        res = mib.extract_entity_chassis(
            classes={"1": 9, "2": 3, "3": 10},
            models={"1": b"PWR-C1-350WAC", "2": b"C9300-48P", "3": b"SFP-10G-LR"},
            serials={"1": b"PSU123", "2": b"FCW2244L0AA", "3": b"OPT999"},
            soft_revs={"2": b"17.9.4a"},
            descrs={"2": b"Catalyst 9300"},
        )
        self.assertEqual(res["model_name"], "C9300-48P")
        self.assertEqual(res["serial_number"], "FCW2244L0AA")
        self.assertEqual(res["os_version"], "17.9.4a")

    def test_parse_os_from_sysdescr(self):
        samples = [
            ("Cisco IOS Software [Bengaluru], Catalyst L3 Switch Software, Version 17.6.3, RELEASE SOFTWARE", "17.6.3"),
            ("Huawei Versatile Routing Platform Software VRP (R) software, Version 8.210 (NE40E V800R021C00)", "8.210 (NE40E V800R021C00)"),
            ("Juniper Networks, Inc. qfx5110-48s-4c Ethernet Switch, kernel JUNOS 21.4R3.15, Build date", "21.4R3.15"),
            ("RouterOS CCR2116-12G-4S+", "CCR2116-12G-4S+"),
            ("Arista Networks EOS version 4.29.2F running on an Arista Networks DCS-7050SX3", "4.29.2F"),
        ]
        for descr, expected in samples:
            with self.subTest(expected=expected):
                self.assertEqual(mib.parse_os_from_sysdescr(descr), expected)

    def test_interface_identity_and_saturated_speed_are_not_invented(self):
        rows = mib.parse_interfaces({
            "name": {"1": b"100GE1/0/1", "2": b"custom-name"},
            "descr": {"1": b"Actual device description", "2": b"Port-channel2", "3": b"Ethernet3"},
            "alias": {"1": b"Actual alias"},
            "oper": {"1": 1, "2": 1, "3": 1, "4": 1, "5": 1},
            "speed": {"1": 4294967295, "2": 4294967295, "3": 1000000000, "4": 4294967296},
            "high_speed": {"1": 100000},
        })
        self.assertEqual([r.name for r in rows], ["100GE1/0/1", "custom-name", "Ethernet3", "ifIndex 4", "ifIndex 5"])
        self.assertEqual([r.speed_mbps for r in rows], [100000, 0, 1000, 0, 0])
        self.assertEqual(rows[0].alias, "Actual alias")
        self.assertEqual(rows[0].descr, "Actual device description")
        self.assertEqual(rows[0].name_source, "IF-MIB ifName")
        self.assertEqual(rows[2].name_source, "IF-MIB ifDescr")
        self.assertEqual(rows[3].name_source, "IF-MIB ifIndex (name unavailable)")

    def test_parse_interfaces_and_physical_port_summary(self):
        cols = {
            "descr": {"1": b"GigabitEthernet1/0/1", "2": b"TenGigabitEthernet1/1/1", "3": b"Vlan100", "4": b"Loopback0"},
            "name": {"1": b"Gi1/0/1", "2": b"Te1/1/1", "3": b"Vl100", "4": b"Lo0"},
            "alias": {"1": b"Uplink-Core", "2": b"10G-Spine"},
            "type": {"1": 6, "2": 6, "3": 53, "4": 24},
            "mtu": {"1": 1500, "2": 9216, "3": 1500},
            "speed": {"1": 1000000000, "2": 4294967295},
            "high_speed": {"1": 1000, "2": 10000},
            "mac": {"1": b"\x00\x11\x22\x33\x44\x55"},
            "admin": {"1": 1, "2": 1, "3": 1, "4": 1},
            "oper": {"1": 1, "2": 2, "3": 1, "4": 1},
            "in_errors": {"1": 3, "2": 0},
            "out_errors": {"1": 1, "2": 0},
            "in_discards": {"1": 0},
            "out_discards": {"1": 2},
        }
        rows = mib.parse_interfaces(cols)
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0].name, "Gi1/0/1")
        self.assertEqual(rows[0].alias, "Uplink-Core")
        self.assertEqual(rows[0].mac, "00:11:22:33:44:55")
        self.assertEqual(rows[0].speed_mbps, 1000)
        self.assertEqual(rows[1].speed_mbps, 10000)
        self.assertTrue(rows[0].is_physical)
        self.assertTrue(rows[1].is_physical)
        self.assertFalse(rows[2].is_physical)
        self.assertFalse(rows[3].is_physical)

        total, up = mib.summarize_ports(cols["type"], cols["oper"], cols["name"], cols["descr"])
        self.assertEqual((total, up), (2, 1))

    def test_parse_lldp_and_cdp_neighbors(self):
        lldp = mib.parse_lldp_neighbors(
            loc_port_ids={"10": b"Te1/1/1"},
            loc_port_descs={},
            rem_sys_names={"100.10.1": b"dist-sw-02.bdren"},
            rem_port_ids={"100.10.1": b"Ethernet1/49"},
            rem_port_descs={},
            rem_sys_descs={"100.10.1": b"Arista EOS"},
            rem_man_addrs={"100.10.1.1.4.10.252.0.12": 1},
        )
        self.assertEqual(len(lldp), 1)
        self.assertEqual(lldp[0].protocol, "LLDP")
        self.assertEqual(lldp[0].local_port, "Te1/1/1")
        self.assertEqual(lldp[0].remote_device, "dist-sw-02.bdren")
        self.assertEqual(lldp[0].remote_ip, "10.252.0.12")

        cdp = mib.parse_cdp_neighbors(
            device_ids={"1.7": b"core-rtr-01"},
            device_ports={"1.7": b"GigabitEthernet0/0/1"},
            platforms={"1.7": b"Cisco ASR1001-X"},
            addrs={"1.7": bytes((10, 252, 0, 1))},
            versions={"1.7": b"IOS-XE 17.3"},
            if_names={"1": b"Gi0/1"},
        )
        self.assertEqual(len(cdp), 1)
        self.assertEqual(cdp[0].protocol, "CDP")
        self.assertEqual(cdp[0].local_port, "Gi0/1")
        self.assertEqual(cdp[0].remote_ip, "10.252.0.1")

    def test_cisco_fru_powered_modules_are_not_supplies(self):
        states = {str(i): 2 for i in range(22)}
        labels = {i: b"Multirate 10GBASE-SR, SMF" for i in states}
        labels.update({"1": b"ASR9K Route Switch Processor", "2": b"ASR9K Route Switch Processor"})
        for classes in (None, {}, {i: 9 for i in states}):
            with self.subTest(classes=bool(classes)):
                self.assertEqual(mib.parse_cisco_fru_psu(states, labels, classes), (0, 0, ""))
        self.assertEqual(mib.parse_cisco_fru_psu(states), (0, 0, ""))

    def test_cisco_fru_only_positive_psu_evidence_counts_without_class_six(self):
        labels = {"1": b"AC Power Supply", "2": b"Power Module", "3": b"Power Supply Fan",
                  "4": b"PSU 1 Voltage", "5": b"Power Supply Tray", "6": b"PSU 2 Not Present",
                  "7": b"Power Supply", "8": b"PoE Power Controller", "9": b"Line Card",
                  "10": b"Current 0/PM0/SP", "11": b"PSU 2 temperature"}
        states = {i: 2 for i in labels}
        states.update({"2": 8, "12": 2, "13": 2, "14": 2})
        self.assertEqual(
            mib.parse_cisco_fru_psu(states, labels, {"1": 9, "2": 9, "7": 8, "11": 8},
                                    ent_names={"12": b"0/PM0/SP", "13": b"0/PT0-PM1"},
                                    ent_models={"14": b"PWR-3KW-AC-V2"}),
            (5, 4, "AC Power Supply: ON, Power Module: DOWN, 0/PM0/SP: ON, 0/PT0-PM1: ON, PWR-3KW-AC-V2: ON"),
        )

    def test_cisco_fru_authoritative_class_and_empty_slots(self):
        self.assertEqual(mib.parse_cisco_envmon_psu({"1": b"PS1 Empty"}, {"1": 1}), (0, 0, ""))
        self.assertEqual(
            mib.parse_entity_state_psu({"1": 6, "2": 6}, {"1": 3, "2": 3},
                                       {"1": b"PS1", "2": b"PS2 Not Present"}),
            (1, 1, "PS1: ON"),
        )
        self.assertEqual(
            mib.parse_cisco_fru_psu({"1": 2, "2": 5, "3": 2, "4": 2},
                                    {"1": b"AC", "2": b"AC", "3": b"PSU empty", "4": b"PSU-A"},
                                    {"1": 6, "2": 6, "3": 6, "4": 9},
                                    ent_names={"1": b"PS1", "2": b"PS2"}),
            (2, 1, "PS1: ON, PS2: DOWN"),
        )

    def test_cisco_inventory_walks_identify_supplies_without_class_data(self):
        from unittest.mock import Mock
        from domain.snmp.entities import SnmpTarget
        from infrastructure.snmp.client import UdpSnmpClient

        client = UdpSnmpClient()
        target = SnmpTarget(ip="192.0.2.1", port=161, community="test")
        client._resolve_pinned = lambda host: host
        client._open_socket = lambda *args: (Mock(), None)
        client._get = lambda *args: {mib.OID_SYS_OBJECT_ID: b"1.3.6.1.4.1.9.1.1"}
        client._safe_get = lambda *args: {}
        tables = {mib.OID_CISCO_FRU_PSU_OPER: {"1": 2, "2": 2, "3": 8},
                  mib.OID_ENT_PHYSICAL_DESCR: {"1": b"ASR9K Route Switch Processor"},
                  mib.OID_ENT_PHYSICAL_NAME: {"2": b"0/PM1/SP"},
                  mib.OID_ENT_PHYSICAL_MODEL: {"3": b"PWR-3KW-AC-V2"}}
        client._safe_walk = lambda *args: tables.get(args[-1], {})
        for full in (True, False):
            snap = client.poll_inventory(target, include_static=full)
            self.assertEqual((snap.psu_total, snap.psu_on, snap.psu_detail),
                             (2, 1, "0/PM1/SP: ON, PWR-3KW-AC-V2: DOWN"))
        tables[mib.OID_CISCO_FRU_PSU_OPER] = {"1": 2}
        tables[mib.OID_ENT_PHYSICAL_MODEL] = {}
        tables[mib.OID_ENT_PHYSICAL_NAME] = {}
        snap = client.poll_inventory(target, include_static=False)
        self.assertTrue(snap.fru_inventory_read)
        self.assertEqual((snap.psu_total, snap.psu_on, snap.psu_detail), (0, 0, ""))
        # A partial read with the PSU class but no matching operational row is inconclusive.
        tables[mib.OID_ENT_PHYSICAL_CLASS] = {"1": 9, "2": 6}
        self.assertFalse(client.poll_inventory(target).fru_inventory_read)
        tables.clear()
        self.assertFalse(client.poll_inventory(target).fru_inventory_read)

    def test_xr_module_is_distinct_from_slot_host_and_sensor_without_part_numbers(self):
        modules = mib.cisco_power_modules(
            {"1": 5, "2": 6, "3": 9, "4": 8, "5": 6}, {"3": b"Power-Module host", "5": b"Not Present"},
            {"1": b"slot 0/PM0", "2": b"power-module 0/PM0/SP", "3": b"module 0/PM0/SP",
             "4": b"capacity 0/PM0/SP", "5": b"power-module 0/PM1/SP"}, {}, {}, {},
        )
        self.assertEqual(modules, {"2": "power-module 0/PM0/SP"})
        self.assertEqual(mib.present_psu_detail({i: f"PSU-{i}" for i in range(24)}), "24 power supplies: PRESENT")

    def test_ios_xr_supplies_with_separate_inventory_and_status(self):
        from unittest.mock import Mock
        from domain.snmp.entities import SnmpTarget
        from infrastructure.snmp.client import UdpSnmpClient

        target = SnmpTarget(ip="192.0.2.1", port=161, community="test")
        client = UdpSnmpClient()
        client._resolve_pinned = lambda host: host
        client._open_socket = lambda *args: (Mock(), None)
        client._get = lambda *args: {mib.OID_SYS_OBJECT_ID: b"1.3.6.1.4.1.9.1.1",
                                     mib.OID_SYS_DESCR: b"Cisco IOS XR Software"}
        client._safe_get = lambda *args: {}
        tables = {
            mib.OID_ENT_PHYSICAL_CLASS: {"1": 3, "2": 9, "3": 9, "4": 9, "5": 8, "6": 5, "7": 9},
            mib.OID_ENT_PHYSICAL_MODEL: {"1": b"ASR-9006-DC", "2": b"PWR-2KW-DC-V2", "3": b"PWR-2KW-DC-V2",
                                         "4": b"A9K-RSP", "7": b"host"},
            mib.OID_ENT_PHYSICAL_NAME: {"2": b"0/PS0/M0/SP", "3": b"0/PS0/M1/SP", "4": b"0/RSP0/CPU0",
                                        "5": b"voltage 0/PM0/SP", "6": b"slot 0/PM2", "7": b"module 0/PM0/SP"},
            mib.OID_ENT_PHYSICAL_DESCR: {"4": b"Route Switch Processor", "7": b"Power-Module host"},
            mib.OID_CISCO_FRU_CURRENT: {"2": 2000, "3": 0, "4": -32, "5": 110, "6": 200, "7": 2000},
        }
        client._safe_walk = lambda *args: tables.get(args[-1], {})
        for full in (True, False):
            snap = client.poll_inventory(target, include_static=full)
            self.assertEqual((snap.psu_total, snap.psu_on), (0, 0))
            self.assertEqual(snap.psu_detail, "0/PS0/M0/SP: PRESENT, 0/PS0/M1/SP: PRESENT")
        tables[mib.OID_ENT_STATE_OPER] = {"2": 3, "3": 2, "4": 3}
        snap = client.poll_inventory(target)
        self.assertEqual((snap.psu_total, snap.psu_on, snap.psu_detail),
                         (2, 1, "0/PS0/M0/SP: ON, 0/PS0/M1/SP: DOWN"))
        tables.clear()
        tables[mib.OID_CISCO_FRU_PSU_OPER] = {"2": 2, "4": 2}
        tables[mib.OID_CISCO_FRU_CURRENT] = {"2": 2000, "4": -32}
        snap = client.poll_inventory(target)
        self.assertEqual((snap.psu_total, snap.psu_on, snap.psu_detail), (1, 1, "PSU-2: ON"))

    def test_psu_parsers_for_vendors_and_entity_state(self):
        # Cisco EnvMon: 1=normal, 5=notPresent(skipped), 3=critical
        self.assertEqual(
            mib.parse_cisco_envmon_psu(
                {"1": b"Sw1 PS1", "2": b"Sw1 PS2", "3": b"Empty Bay"},
                {"1": 1, "2": 3, "3": 5},
            ),
            (2, 1, "Sw1 PS1: ON, Sw1 PS2: DOWN"),
        )
        # Cisco FRU: 2=on, 8=offEnvPower
        self.assertEqual(
            mib.parse_cisco_fru_psu({"10": 2, "11": 8}, {"10": b"PSU-A", "11": b"PSU-B"}),
            (2, 1, "PSU-A: ON, PSU-B: DOWN"),
        )
        # Huawei device MIB: 1=normal, 2=fault, 3=absent
        self.assertEqual(
            mib.parse_huawei_psu({"1": 1, "2": 2, "3": 3}),
            (2, 1, "PSU-1: ON, PSU-2: DOWN"),
        )
        # Juniper: 2/7=ON (running/standby), 3=ready, 6=down, 1=unknown(skipped)
        self.assertEqual(
            mib.parse_juniper_psu(
                {"2.1.0.0": b"PEM 0", "2.2.0.0": b"PEM 1", "2.3.0.0": b"PEM 2", "2.4.0.0": b"PEM 3", "9.1.0.0": b"Routing Engine 0"},
                {"2.1.0.0": 2, "2.2.0.0": 6, "2.3.0.0": 7, "2.4.0.0": 1, "9.1.0.0": 2},
            ),
            (3, 2, "PEM 0: ON, PEM 1: DOWN, PEM 2: ON"),
        )
        # MikroTik scalar + RouterOS v7 gauges
        self.assertEqual(mib.parse_mikrotik_psu(1, 0), (2, 1, "PSU-1: ON, PSU-2: DOWN"))
        self.assertEqual(
            mib.parse_mikrotik_psu(
                None,
                None,
                {"1": b"psu1-state", "2": b"psu2-state", "3": b"cpu-temperature"},
                {"1": 1, "2": 1, "3": 42},
            ),
            (2, 2, "psu1-state: ON, psu2-state: ON"),
        )
        # Fortinet: 0=ON, 1=alarm
        self.assertEqual(
            mib.parse_fortinet_psu({"1": b"PS1", "2": b"PS2", "3": b"FAN1"}, {"1": 0, "2": 1, "3": 0}),
            (1, 0, "PS1: UNKNOWN, PS2: DOWN"),
        )
        # HPE Comware + RFC 4268 ENTITY-STATE-MIB
        self.assertEqual(
            mib.parse_hpe_psu({"10": 6, "11": 6, "12": 9}, {"10": 2, "11": 41, "12": 2}),
            (2, 1, "PSU-10: ON, PSU-11: DOWN"),
        )
        self.assertEqual(
            mib.parse_entity_state_psu({"5": 6, "6": 6}, {"5": 3, "6": 2}, {"5": b"PWR1", "6": b"PWR2"}),
            (2, 1, "PWR1: ON, PWR2: DOWN"),
        )

    def test_cpu_parser_and_vendor_detection(self):
        self.assertEqual(mib.vendor_from_sysoid("1.3.6.1.4.1.9.1.1208"), "cisco")
        self.assertEqual(mib.vendor_from_sysoid(".1.3.6.1.4.1.2011.2.23"), "huawei")
        self.assertEqual(mib.vendor_from_sysoid("1.3.6.1.4.1.14988.1"), "mikrotik")
        self.assertEqual(mib.parse_cpu_percent({"1": 14, "2": 82, "3": 999}, mode="max"), 82)
        self.assertEqual(mib.parse_cpu_percent({"1": 20, "2": 40}, mode="avg"), 30)
        self.assertIsNone(mib.parse_cpu_percent({"1": -1, "2": 105}))

    def test_temperature_parsers(self):
        self.assertEqual(
            mib.parse_cisco_envmon_temp(
                {"1": b"Chassis Inlet", "2": b"ASIC Hotspot", "3": b"Unused"},
                {"1": 31, "2": 46, "3": 80},
                {"1": 1, "2": 1, "3": 5},
            ),
            (46, "ASIC Hotspot: 46°C, Chassis Inlet: 31°C"),
        )
        # Prefers chassis sensors over warm SFP optical transceiver sensors
        self.assertEqual(
            mib.parse_entity_sensor_temp(
                {"10": 8, "11": 8, "12": 10},
                {"10": 9, "11": 9, "12": 9},
                {"10": 1, "11": 0, "12": 0},
                {"10": 425, "11": 54, "12": 1200},
                {"10": 1, "11": 1, "12": 1},
                {"10": b"Inlet Temp", "11": b"Gi0/0/1 SFP Transceiver", "12": b"Fan"},
            ),
            (42, "Inlet Temp: 42°C"),
        )
        self.assertEqual(
            mib.parse_huawei_temp(
                {"1": 0, "2": 255, "3": 44, "4": 39},
                {"3": b"MPU Board", "4": b"LPU Slot 1"},
            ),
            (44, "MPU Board: 44°C, LPU Slot 1: 39°C"),
        )
        self.assertEqual(
            mib.parse_juniper_temp({"9.1": b"Routing Engine 0", "9.2": b"FPC 0 Intake"}, {"9.1": 45, "9.2": 37}),
            (45, "Routing Engine 0: 45°C, FPC 0 Intake: 37°C"),
        )
        self.assertEqual(
            mib.parse_mikrotik_temp(380, 490),
            (49, "CPU: 49°C, Board: 38°C"),
        )
        self.assertEqual(
            mib.parse_mikrotik_temp(
                None, None,
                gauge_names={"1": b"cpu-temperature", "2": b"psu1-state"},
                gauge_vals={"1": 52, "2": 1},
                gauge_types={"1": 1, "2": 0},
            ),
            (52, "cpu-temperature: 52°C"),
        )
        self.assertEqual(
            mib.parse_fortinet_temp({"1": b"CPU DTS", "2": b"PS1 Status"}, {"1": b"48.4 C", "2": b"0"}),
            (48, "CPU DTS: 48°C"),
        )
        self.assertEqual(
            mib.parse_hpe_temp({"1": 65535, "2": 41}, {"2": b"Slot 1 Sensor"}),
            (41, "Slot 1 Sensor: 41°C"),
        )

    def test_parse_model_from_sysdescr(self):
        samples = [
            ("S5720-28X-LI-AC Huawei Versatile Routing Platform Software VRP (R) software, Version 5.170", "S5720-28X-LI-AC"),
            ("HUAWEI S5720-52X-PWR-SI-AC Routing Switch Huawei Versatile Routing Platform Software", "S5720-52X-PWR-SI-AC"),
            ("Huawei Versatile Routing Platform Software VRP (R) software, Version 8.210 (NE40E V800R021C00SPC600)", "NE40E"),
            ("RouterOS CCR2004-1G-12S+2XS", "CCR2004-1G-12S+2XS"),
            ("Juniper Networks, Inc. ex4300-48t internet router, kernel JUNOS 18.4R3", "ex4300-48t"),
            ("Arista Networks EOS version 4.28.3M running on an Arista Networks DCS-7050SX-64", "DCS-7050SX-64"),
            ("Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E", "C2960X"),
        ]
        for descr, expected in samples:
            with self.subTest(expected=expected):
                self.assertEqual(mib.parse_model_from_sysdescr(descr), expected)
        self.assertTrue(mib.is_generic_model_name("Chassis"))
        self.assertTrue(mib.is_generic_model_name("  "))
        self.assertFalse(mib.is_generic_model_name("ASR1002"))

    def test_parse_interfaces_filters_mpls_sublayers_and_classifies_logical_types(self):
        cols = {
            "descr": {
                "1": b"GigabitEthernet0/0/0",
                "2": b"GigabitEthernet0/0/0-mpls layer",
                "3": b"TenGigabitEthernet0/0/24-mpls layer",
                "4": b"GigabitEthernet0/0/11.ServiceInstance.1",
                "5": b"BD944",
                "6": b"Virtual-PPP4001",
                "7": b"Null0",
            },
            "name": {
                "1": b"Gi0/0/0",
                "2": b"Gi0/0/0",
                "3": b"Te0/0/24",
                "4": b"Gi0/0/11.SI.1",
                "5": b"BD944",
                "6": b"Vi4001",
                "7": b"Nu0",
            },
            "alias": {
                "1": b"Primary-Uplink",
                "5": b"***Connected to GOVT-ZIA-MOHILA-CLG_Feni***",
            },
            "type": {"1": 6, "2": 166, "3": 166, "4": 6, "5": 6, "6": 23, "7": 1},
            "admin": {"1": 1, "2": 1, "3": 1, "4": 1, "5": 2, "6": 1, "7": 1},
            "oper": {"1": 1, "2": 1, "3": 1, "4": 2, "5": 2, "6": 2, "7": 1},
        }
        rows = mib.parse_interfaces(cols)
        by_name = {r.name: r for r in rows}
        self.assertEqual(len(rows), 5)
        self.assertNotIn("Te0/0/24", by_name)
        self.assertTrue(by_name["Gi0/0/0"].is_physical)
        self.assertEqual(by_name["Gi0/0/0"].descr, "GigabitEthernet0/0/0")
        for logical in ("Gi0/0/11.SI.1", "BD944", "Vi4001", "Nu0"):
            self.assertIn(logical, by_name)
            self.assertFalse(by_name[logical].is_physical, logical)

        total, up = mib.summarize_ports(cols["type"], cols["oper"], cols["name"], cols["descr"])
        self.assertEqual((total, up), (1, 1))

    def test_cisco_asr920_cylon_normal_and_overheat_temperature(self):
        # Reproduces exact Cisco ASR 920 CLI sensors where Temp: CYLON (internal ASIC die) is 80C Normal
        # while chassis/CPU/board/inlet/outlet/PEM temps are 25-53C.
        types = {
            "1": 3, "2": 8, "3": 8, "4": 8, "5": 8, "6": 8,
            "7": 8, "8": 8, "9": 8, "10": 8, "11": 8,
        }
        scales = {k: 9 for k in types}
        precs = {k: 0 for k in types}
        vals = {
            "1": 2, "2": 28, "3": 27, "4": 27, "5": 25, "6": 28,
            "7": 80, "8": 35, "9": 31, "10": 53, "11": 28,
        }
        stats = {k: 1 for k in types}
        descrs = {
            "1": b"PEM Iout",
            "2": b"Temp: Temp 3",
            "3": b"Temp: Temp 2",
            "4": b"Temp: Temp 3",
            "5": b"Temp: Temp 2",
            "6": b"Temp: FC PWM",
            "7": b"Temp: CYLON",
            "8": b"Temp: BOARD",
            "9": b"Temp: Outlet",
            "10": b"Temp: CPU",
            "11": b"Temp: Inlet",
        }
        thresh_sevs = {"7.1": 20, "8.1": 10, "9.1": 10, "10.1": 10, "11.1": 10}
        thresh_rels = {"7.1": 4, "8.1": 4, "9.1": 4, "10.1": 4, "11.1": 4}
        thresh_vals = {"7.1": 105, "8.1": 75, "9.1": 70, "10.1": 90, "11.1": 60}
        thresh_evals = {"7.1": 2, "8.1": 2, "9.1": 2, "10.1": 2, "11.1": 2}

        # With entSensorThresholdTable present and all false (Normal):
        self.assertEqual(
            mib.parse_entity_sensor_temp(
                types, scales, precs, vals, stats, descrs,
                thresh_sevs, thresh_rels, thresh_vals, thresh_evals, include_alert=True,
            ),
            (53, "Temp: CPU: 53°C, Temp: BOARD: 35°C, Temp: Outlet: 31°C, Temp: Inlet: 28°C", False),
        )
        # Without entSensorThresholdTable fallback: CYLON (silicon die < 100C) still excluded cleanly
        self.assertEqual(
            mib.parse_entity_sensor_temp(types, scales, precs, vals, stats, descrs, include_alert=True),
            (53, "Temp: CPU: 53°C, Temp: BOARD: 35°C, Temp: Outlet: 31°C, Temp: Inlet: 28°C", False),
        )

        # CYLON genuinely overheats to 108C (eval=1 with sev=20, and >=100C without threshold table):
        hot_cylon_vals = {**vals, "7": 108}
        hot_cylon_evals = {**thresh_evals, "7.1": 1}
        peak, detail, alert = mib.parse_entity_sensor_temp(
            types, scales, precs, hot_cylon_vals, stats, descrs,
            thresh_sevs, thresh_rels, thresh_vals, hot_cylon_evals, include_alert=True,
        )
        self.assertEqual(peak, 108)
        self.assertTrue(detail.startswith("Temp: CYLON: 108°C"), detail)
        self.assertTrue(alert)
        peak_no_th, detail_no_th, alert_no_th = mib.parse_entity_sensor_temp(
            types, scales, precs, hot_cylon_vals, stats, descrs, include_alert=True,
        )
        self.assertEqual(peak_no_th, 108)
        self.assertTrue(detail_no_th.startswith("Temp: CYLON: 108°C"), detail_no_th)
        self.assertTrue(alert_no_th)

        # Inlet breaches its own 60C threshold at 62C -> triggers alert even below 70C
        warm_inlet_vals = {**vals, "11": 62}
        warm_inlet_evals = {**thresh_evals, "11.1": 1}
        peak, detail, alert = mib.parse_entity_sensor_temp(
            types, scales, precs, warm_inlet_vals, stats, descrs,
            thresh_sevs, thresh_rels, thresh_vals, warm_inlet_evals, include_alert=True,
        )
        self.assertEqual(peak, 62)
        self.assertTrue(detail.startswith("Temp: Inlet: 62°C"), detail)
        self.assertTrue(alert)

        # Unlisted high-envelope sensor (Hotspot 78C with high threshold 105C, Normal) is ignored when cooler sensors exist
        hs_peak, hs_detail, hs_alert = mib.parse_entity_sensor_temp(
            types={"1": 8, "2": 8, "3": 8},
            scales={"1": 9, "2": 9, "3": 9},
            precs={"1": 0, "2": 0, "3": 0},
            values={"1": 78, "2": 30, "3": 36},
            statuses={"1": 1, "2": 1, "3": 1},
            ent_descrs={"1": b"Temp: Hotspot", "2": b"Temp: Inlet", "3": b"Temp: BOARD"},
            thresh_sevs={"1.1": 20, "2.1": 10, "3.1": 10},
            thresh_rels={"1.1": 4, "2.1": 4, "3.1": 4},
            thresh_vals={"1.1": 105, "2.1": 60, "3.1": 75},
            thresh_evals={"1.1": 2, "2.1": 2, "3.1": 2},
            include_alert=True,
        )
        self.assertEqual((hs_peak, hs_detail, hs_alert), (36, "Temp: BOARD: 36°C, Temp: Inlet: 30°C", False))

        # CISCO-ENVMON-MIB: warning state at 64C with threshold 60C raises alert; state=1 Normal stays clear
        self.assertEqual(
            mib.parse_cisco_envmon_temp(
                {"1": b"Chassis Inlet", "2": b"Core"},
                {"1": 64, "2": 50},
                {"1": 2, "2": 1},
                {"1": 60, "2": 75},
                include_alert=True,
            ),
            (64, "Chassis Inlet: 64°C, Core: 50°C", True),
        )
        self.assertEqual(
            mib.parse_cisco_envmon_temp(
                {"1": b"Chassis Inlet", "2": b"CYLON"},
                {"1": 28, "2": 80},
                {"1": 1, "2": 1},
                {"1": 60, "2": 105},
                include_alert=True,
            ),
            (28, "Chassis Inlet: 28°C", False),
        )

    def test_optical_tx_rx_power_parsers(self):
        from domain.snmp.entities import InterfaceRow

        interfaces = [
            InterfaceRow(1, "Gi0/0/0", "GigabitEthernet0/0/0", "", 6, "up", "up", 1000, 1500, "", 0, 0, 0, 0, True),
            InterfaceRow(2, "Gi0/0/1", "GigabitEthernet0/0/1", "", 6, "up", "up", 1000, 1500, "", 0, 0, 0, 0, True),
            InterfaceRow(3, "Te0/0/24", "TenGigabitEthernet0/0/24", "", 6, "up", "up", 10000, 1500, "", 0, 0, 0, 0, True),
            InterfaceRow(4, "Hu0/0/0", "HundredGigabitEthernet0/0/0", "", 6, "up", "up", 100000, 1500, "", 0, 0, 0, 0, True),
            InterfaceRow(5, "Vl100", "Vlan100", "", 53, "up", "up", 0, 1500, "", 0, 0, 0, 0, False),
        ]

        # Cisco / RFC 3433: alias mapping + containedIn + Cisco ASR slot string + direct name + watts DOM + ignore PEM Pin
        opt = mib.parse_entity_sensor_optical(
            types={"101": 14, "102": 14, "103": 14, "104": 14, "105": 6, "106": 6, "107": 14, "108": 14, "200": 6},
            scales={"101": 9, "102": 9, "103": 9, "104": 9, "105": 7, "106": 7, "107": 9, "108": 9, "200": 9},
            precs={"101": 1, "102": 1, "103": 1, "104": 1, "105": 0, "106": 0, "107": 1, "108": 1, "200": 0},
            values={"101": -24, "102": -51, "103": -18, "104": -64, "105": 500, "106": 250, "107": -20, "108": -35, "200": 37},
            statuses={k: 1 for k in ("101", "102", "103", "104", "105", "106", "107", "108", "200")},
            ent_descrs={
                "101": b"SFP Transmit Power Sensor",
                "102": b"SFP Receive Power Sensor",
                "103": b"subslot 0/0 transceiver 24 Tx Power Sensor",
                "104": b"subslot 0/0 transceiver 24 Rx Power Sensor",
                "105": b"Gi0/0/1 Transmit Optical Power",
                "106": b"Gi0/0/1 Receive Optical Power",
                "107": b"Hu0/0/0 Lane 1 Receive Power",
                "108": b"Hu0/0/0 Lane 2 Receive Power",
                "200": b"PEM Pin",
            },
            ent_names={"10": b"SFP Container 0"},
            ent_contained_in={"101": 10, "102": 10},
            ent_aliases={"10.0": b"1.3.6.1.2.1.2.2.1.1.1"},
            interfaces=interfaces,
        )
        self.assertEqual(opt[1], {"tx": -2.4, "rx": -5.1})
        self.assertEqual(opt[2]["tx"], -3.01)
        self.assertEqual(opt[2]["rx"], -6.02)
        self.assertEqual(opt[3], {"tx": -1.8, "rx": -6.4})
        self.assertEqual(opt[4], {"tx": None, "rx": -3.5})  # min (weakest) lane
        self.assertNotIn(5, opt)

        attached = mib.attach_optical_power(interfaces, opt)
        self.assertEqual((attached[0].tx_power_dbm, attached[0].rx_power_dbm), (-2.4, -5.1))
        self.assertIsNone(attached[4].tx_power_dbm)

        # Huawei (0.01 dBm + sentinel skip), Juniper (0.01 dBm), MikroTik (0.001 dBm), HPE (0.01 dBm)
        hw = mib.parse_huawei_optical(
            rx_vals={"501": -520, "502": -1},
            tx_vals={"501": -210, "502": 0},
            ent_descrs={"501": b"XGigabitEthernet0/0/24 Optical Transceiver", "502": b"Gi0/0/0"},
            interfaces=interfaces,
        )
        self.assertEqual(hw, {3: {"tx": -2.1, "rx": -5.2}})

        jnx = mib.parse_juniper_optical(rx_vals={"1": -450, "2": 0}, tx_vals={"1": 150, "2": 0}, interfaces=interfaces)
        self.assertEqual(jnx, {1: {"tx": 1.5, "rx": -4.5}})

        mt_ifaces = [InterfaceRow(10, "sfp-sfpplus1", "sfp-sfpplus1", "", 6, "up", "up", 10000, 1500, "", 0, 0, 0, 0, True)]
        mt = mib.parse_mikrotik_optical(
            names={"1": b"sfp-sfpplus1"},
            tx_vals={"1": -2943},
            rx_vals={"1": -6120},
            interfaces=mt_ifaces,
        )
        self.assertEqual(mt, {10: {"tx": -2.94, "rx": -6.12}})

        hpe = mib.parse_hpe_optical(
            tx_vals={"1": -178, "2": 2147483647},
            rx_vals={"1": -610, "2": 2147483647},
            interfaces=interfaces,
        )
        self.assertEqual(hpe, {1: {"tx": -1.78, "rx": -6.1}})

    def test_alarmed_aux_sensor_and_module_optical_and_huawei_mapping(self):
        from domain.snmp.entities import InterfaceRow

        # Alarmed auxiliary sensor must remain in detail even when normal chassis sensors fill normal slots
        peak, detail, alert = mib.parse_entity_sensor_temp(
            types={str(i): 8 for i in range(1, 9)},
            scales={str(i): 9 for i in range(1, 9)},
            precs={str(i): 0 for i in range(1, 9)},
            values={"1": 31, "2": 32, "3": 33, "4": 34, "5": 35, "6": 36, "7": 37, "8": 108},
            statuses={str(i): 1 for i in range(1, 9)},
            ent_descrs={
                "1": b"Temp: Inlet 1", "2": b"Temp: Inlet 2", "3": b"Temp: Outlet 1",
                "4": b"Temp: BOARD 1", "5": b"Temp: BOARD 2", "6": b"Temp: CPU 1",
                "7": b"Temp: CPU 2", "8": b"Temp: CYLON",
            },
            thresh_sevs={"8.1": 20},
            thresh_rels={"8.1": 4},
            thresh_vals={"8.1": 105},
            thresh_evals={"8.1": 1},
            include_alert=True,
        )
        self.assertEqual(peak, 108)
        self.assertTrue(alert)
        self.assertIn("Temp: CYLON: 108°C", detail)

        # Transceiver description mentioning "Module" must parse for both dBm (type=14) and watts (type=6)
        interfaces = [
            InterfaceRow(1, "Gi0/0/0", "GigabitEthernet0/0/0", "", 6, "up", "up", 1000, 1500, "", 0, 0, 0, 0, True),
            InterfaceRow(2, "Gi0/0/1", "GigabitEthernet0/0/1", "", 6, "up", "up", 1000, 1500, "", 0, 0, 0, 0, True),
        ]
        opt = mib.parse_entity_sensor_optical(
            types={"1": 14, "2": 14, "3": 6, "4": 6, "5": 6},
            scales={"1": 9, "2": 9, "3": 7, "4": 7, "5": 9},
            precs={"1": 1, "2": 1, "3": 0, "4": 0, "5": 0},
            values={"1": -25, "2": -55, "3": 500, "4": 250, "5": 120},
            statuses={str(i): 1 for i in range(1, 6)},
            ent_descrs={
                "1": b"Gi0/0/0 SFP Module 1 Tx Power",
                "2": b"Gi0/0/0 SFP Module 1 Rx Power",
                "3": b"Gi0/0/1 SFP Module 2 Tx Power",
                "4": b"Gi0/0/1 SFP Module 2 Rx Power",
                "5": b"PEM Power Supply Input",
            },
            interfaces=interfaces,
        )
        self.assertEqual(opt[1], {"tx": -2.5, "rx": -5.5})
        self.assertEqual(opt[2], {"tx": -3.01, "rx": -6.02})

        # Unresolved Huawei entPhysicalIndex without matching interface descr must NOT fall back to ifIndex=int(idx)
        hw = mib.parse_huawei_optical(
            rx_vals={"1": -520},
            tx_vals={"1": -210},
            ent_descrs={},
            interfaces=interfaces,
        )
        self.assertEqual(hw, {})

    def test_huawei_psu_oid_and_multi_tier_parsers(self):
        # Must point to HUAWEI-LswDEVM-MIB::hwdevMPowerStatus (not hwSlotType 2011.6.3.3.2.1.2)
        self.assertEqual(mib.OID_HW_DEV_PSU_STATUS, "1.3.6.1.4.1.2011.2.23.1.9.1.2.1.2")
        self.assertEqual(
            mib.parse_huawei_psu({"1": 1, "2": 2, "3": 3, "4": 4}),
            (2, 1, "PSU-1: ON, PSU-2: DOWN"),
        )

        # Tier 1: hwPwrStatusTable (supply=ON, sleep=SLEEP, notSupply=DOWN, absent=skip, dup descr disambiguation)
        self.assertEqual(
            mib.parse_huawei_psu(
                pwr_states={"0.1": 1, "0.2": 3, "0.3": 1, "0.4": 2, "0.5": 4},
                pwr_present={"0.1": 1, "0.2": 1, "0.3": 2, "0.4": 1, "0.5": 1},
                pwr_descrs={
                    "0.1": b"PAC600S12-CB",
                    "0.2": b"PAC600S12-CB",
                    "0.3": b"PAC600S12-CB",
                    "0.4": b"PEM-Backup",
                },
            ),
            (2, 1, "PSU 0/1 (PAC600S12-CB): ON, PSU 0/2 (PAC600S12-CB): SLEEP, PEM-Backup: DOWN"),
        )
        # Non-bytes integer at pwr_descrs is ignored safely -> slot fallback
        self.assertEqual(
            mib.parse_huawei_psu(
                pwr_states={"0.1": 1},
                pwr_present={"0.1": 1},
                pwr_descrs={"0.1": 99},
            ),
            (1, 1, "PSU 0/1: ON"),
        )

        # Tier 2: hwEntityOperStatus + entPhysicalClass==6 (enabled/up=ON, disabled/down=DOWN, present=inventory only, notSupported/absent=skip)
        self.assertEqual(
            mib.parse_huawei_psu(
                ent_classes={"10": 6, "11": 6, "12": 6, "13": 6, "14": 6, "15": 6, "16": 6, "20": 9},
                ent_oper={"10": 3, "11": 11, "12": 2, "13": 12, "14": 18, "15": 1, "16": 19, "20": 3},
                ent_descrs={
                    "10": b"DC Power Module",
                    "11": b"DC Power Module",
                    "12": b"AC Power Unit",
                    "13": b"Aux Power Unit",
                    "14": b"Standby Bay",
                },
                ent_names={"10": b"PWR1", "11": b"PWR2", "12": b"PWR3", "13": b"PWR4", "14": b"PWR5"},
            ),
            (4, 2, "PWR1: ON, PWR2: ON, AC Power Unit: DOWN, Aux Power Unit: DOWN, Standby Bay: PRESENT"),
        )

        # CloudEngine S6730-H-V2 verbose comma descriptions: prefers unique ent_names, sanitizes commas otherwise
        self.assertEqual(
            mib.parse_entity_state_psu(
                ent_classes={"1": 6, "2": 6},
                oper_states={"1": 3, "2": 3},
                ent_descrs={
                    "1": b"Function Module, AC PSU, PAC600S12-EB, Function Module",
                    "2": b"Function Module, AC PSU, PAC600S12-EB, Function Module",
                },
                ent_names={"1": b"PWR1", "2": b"PWR2"},
            ),
            (2, 2, "PWR1: ON, PWR2: ON"),
        )
        self.assertEqual(
            mib.parse_entity_state_psu(
                ent_classes={"1": 6, "2": 6},
                oper_states={"1": 3, "2": 3},
                ent_descrs={
                    "1": b"Function Module, AC PSU, PAC600S12-EB",
                    "2": b"Function Module, AC PSU, PAC600S12-EB",
                },
            ),
            (
                2,
                2,
                "Function Module · AC PSU · PAC600S12-EB: ON, Function Module · AC PSU · PAC600S12-EB: ON",
            ),
        )
        self.assertEqual(
            mib.parse_huawei_temp({"1": 43}, {"1": b"CloudEngine S6730, S6"}),
            (43, "CloudEngine S6730 · S6: 43°C"),
        )

    def test_all_vendor_snmp_cpu_psu_and_temp_support(self):
        from infrastructure.snmp.client import UdpSnmpClient

        # Extended sysObjectID vendor detection
        for oid, expected in (
            ("1.3.6.1.4.1.11.2.3.7.11.160", "hpe"),
            ("1.3.6.1.4.1.47196.4.1.1.1.100", "hpe"),
            ("1.3.6.1.4.1.11863.5.1", "tplink"),
            ("1.3.6.1.4.1.37950.1.1", "vsol"),
        ):
            self.assertEqual(mib.vendor_from_sysoid(oid), expected, oid)

        # CPU parsing: integer, float string, byte percent string, out-of-range 101 sentinel, idle complement
        self.assertEqual(mib.parse_cpu_percent({"1": b"14%", "2": "27.4", "3": "101"}, mode="max"), 27)
        self.assertIsNone(mib.parse_cpu_percent({"1": "101"}))
        self.assertEqual(mib.parse_cpu_idle(82), 18)
        self.assertEqual(mib.parse_cpu_idle(100), 0)
        self.assertIsNone(mib.parse_cpu_idle(105))

        # HP ProCurve PSU (1=notPresent, 6=psMax skipped; 3=ON, 4=DOWN) & BDCOM PSU/Temp
        self.assertEqual(
            mib.parse_hp_procurve_psu({"1": 1, "2": 3, "3": 4, "4": 6}),
            (2, 1, "PSU-2: ON, PSU-3: DOWN"),
        )
        self.assertEqual(mib.parse_bdcom_psu(1), (1, 1, "PSU-A: ON"))
        self.assertEqual(mib.parse_bdcom_psu(2), (1, 1, "PSU-B: ON"))
        self.assertEqual(mib.parse_bdcom_psu(3), (2, 2, "PSU-A: ON, PSU-B: ON"))
        self.assertEqual(mib.parse_bdcom_psu(4), (0, 0, "PSU: UNKNOWN"))
        self.assertEqual(mib.parse_bdcom_temp({"1": 41}, {}, None), (41, "Card-1: 41°C"))
        self.assertEqual(mib.parse_bdcom_temp({}, {}, 39), (39, "Chassis: 39°C"))

        # Huawei temperature prefers concise entPhysicalName when entPhysicalDescr is verbose/comma-separated
        self.assertEqual(
            mib.parse_huawei_temp(
                {"10": 45},
                ent_descrs={"10": b"Board, CloudEngine S6730-H48X6C, S6730-H48X6C-V2"},
                ent_names={"10": b"MPU 0"},
            ),
            (45, "MPU 0: 45°C"),
        )

        # Client _poll_cpu fallback behavior:
        # 1) Huawei all-zero hwEntityCpuUsage falls back to hwCpuDevTable / hwMultiCpuDuty
        client = UdpSnmpClient()
        walk_data = {
            mib.OID_HW_ENT_CPU: {"1": 0, "2": 0},
            mib.OID_HW_CPU_5M: {},
            mib.OID_HW_CPU_1M: {},
            mib.OID_HW_CPU_5S: {},
            mib.OID_HW_CPU_MULTI: {"0.1.0": 14, "0.1.1": 9},
        }
        client._safe_walk = lambda sock, addr, ip, tgt, oid: walk_data.get(oid, {})
        client._safe_get = lambda sock, addr, ip, tgt, oids: {}
        self.assertEqual(client._poll_cpu(None, None, "10.0.0.1", None, "huawei"), 14)

        # 2) Truly idle Huawei device still returns 0 when all fallback OIDs are empty
        walk_data[mib.OID_HW_CPU_MULTI] = {}
        self.assertEqual(client._poll_cpu(None, None, "10.0.0.1", None, "huawei"), 0)

        # 3) Cisco SMB scalar .0 works, ignoring 101 unmeasured sentinel
        get_data = {mib.OID_CISCO_SMB_CPU_5M: 32, mib.OID_CISCO_NXOS_CPU: 101}
        client._safe_walk = lambda sock, addr, ip, tgt, oid: {}
        client._safe_get = lambda sock, addr, ip, tgt, oids: {k: get_data[k] for k in oids if k in get_data}
        self.assertEqual(client._poll_cpu(None, None, "10.0.0.1", None, "cisco"), 32)

        # 4) Arista / generic falls back to UCD-SNMP-MIB::ssCpuIdle (82% idle -> 18% busy)
        get_data = {mib.OID_UCD_CPU_IDLE: 82}
        self.assertEqual(client._poll_cpu(None, None, "10.0.0.1", None, "arista"), 18)

    def test_group_b_mib_and_client_optimizations(self):
        from unittest import mock
        from domain.snmp.entities import SnmpTarget
        from infrastructure.snmp import client as snmp_client_mod

        # Cisco FRU filtered to entPhysicalClass == 6 (powerSupply), skipping modules/fans
        self.assertEqual(
            mib.parse_cisco_fru_psu(
                {"10": 2, "20": 8, "30": 2},
                {"10": b"PSU-A", "20": b"LineCard-1", "30": b"FanTray-1"},
                {"10": 6, "20": 9, "30": 7},
            ),
            (1, 1, "PSU-A: ON"),
        )

        # HPE Comware: 1=notSupported (skip), 4=entityAbsent (skip), 2=normal (ON), 81=sensorError (DOWN)
        self.assertEqual(
            mib.parse_hpe_psu(
                {"10": 6, "11": 6, "12": 6, "13": 6},
                {"10": 2, "11": 81, "12": 4, "13": 1},
            ),
            (2, 1, "PSU-10: ON, PSU-11: DOWN"),
        )

        # Physical port classification: LAG 161 excluded; Po1/Port-channel virtual; Fortinet port1 & OLT pon physical
        self.assertFalse(mib.is_physical_interface(161, "Po1", "Port-channel1"))
        self.assertFalse(mib.is_physical_interface(6, "Po1", "Port-channel1"))
        self.assertFalse(mib.is_physical_interface(6, "Port-channel12", ""))
        self.assertTrue(mib.is_physical_interface(6, "port1", "wan1"))
        self.assertTrue(mib.is_physical_interface(250, "pon0/1", "EPON 0/1"))

        # MikroTik cold POP scalar temp 115 tenths -> 12 C (not 115 C)
        self.assertEqual(mib.parse_mikrotik_temp(115, 285), (28, "CPU: 28°C, Board: 12°C"))
        self.assertEqual(mib.parse_mikrotik_temp(115, None), (12, "Board: 12°C"))

        # Client poll_inventory(include_static=False) skips model/serial/soft_rev/entPhysicalName walks
        client = snmp_client_mod.UdpSnmpClient()
        walked_oids = []
        fake_sock = mock.MagicMock()

        def fake_walk(sock, addr, ip, tgt, oid):
            walked_oids.append(oid)
            if oid == mib.OID_CISCO_CPU_5M_REV:
                return {"1": 17}
            return {}

        client._resolve_pinned = lambda host: "10.0.0.5"
        client._open_socket = lambda ip, port, timeout_s: (fake_sock, (ip, port))
        client._get = lambda sock, addr, ip, tgt, oids: {
            mib.OID_SYS_DESCR: b"Cisco IOS Software, Version 17.6.3",
            mib.OID_SYS_OBJECT_ID: b"1.3.6.1.4.1.9.1.1208",
            mib.OID_SYS_UPTIME: 12345,
            mib.OID_SYS_NAME: b"core-01",
        }
        client._safe_walk = fake_walk
        client._safe_get = lambda sock, addr, ip, tgt, oids: {}

        target = SnmpTarget(ip="10.0.0.5", port=161, community="ro")
        with snmp_client_mod._CPU_OID_LOCK:
            snmp_client_mod._CPU_OID_CACHE.clear()

        snap = client.poll_inventory(target, include_static=False)
        self.assertEqual((snap.model_name, snap.serial_number, snap.os_version), ("", "", ""))
        self.assertNotIn(mib.OID_ENT_PHYSICAL_MODEL, walked_oids)
        self.assertNotIn(mib.OID_ENT_PHYSICAL_SERIAL, walked_oids)
        self.assertNotIn(mib.OID_ENT_PHYSICAL_SOFT_REV, walked_oids)
        self.assertNotIn(mib.OID_ENT_PHYSICAL_NAME, walked_oids)
        self.assertEqual(snap.cpu_percent, 17)

        # Second _poll_cpu hits cached OID in 1 walk (first discovery skipped none, second probes cached OID directly)
        probed = []
        client._safe_walk = lambda sock, addr, ip, tgt, oid: (probed.append(oid) or {"1": 23})
        self.assertEqual(client._poll_cpu(fake_sock, ("10.0.0.5", 161), "10.0.0.5", target, "cisco"), 23)
        self.assertEqual(probed, [mib.OID_CISCO_CPU_5M_REV])

        # A light sweep reads only the single chassis serial, never a spare module.
        classes = {"11": 3, "12": 9}
        client._safe_walk = lambda *args: classes if args[-1] == mib.OID_ENT_PHYSICAL_CLASS else {}
        client._safe_get = lambda *args: {f"{mib.OID_ENT_PHYSICAL_SERIAL}.11": b"CHASSIS123"}
        self.assertEqual(client.poll_inventory(target, include_static=False).serial_number, "CHASSIS123")
        classes["13"] = 3
        self.assertEqual(client.poll_inventory(target, include_static=False).serial_number, "")

    def test_physical_ifdescr_with_dot_and_fortinet_psu_noise_filtered(self):
        self.assertTrue(mib.is_physical_interface(6, "eth0", "Intel Corp. 82599ES"))
        self.assertFalse(mib.is_physical_interface(6, "Gi0/0/11.SI.1", "GigabitEthernet0/0/11.ServiceInstance.1"))
        self.assertEqual(
            mib.parse_fortinet_psu(
                {"1": b"PS1", "2": b"PS1 Temp", "3": b"PS1 Fan", "4": b"PS1 12V", "5": b"PS2"},
                {"1": 0, "2": 1, "3": 1, "4": 1, "5": 1},
            ),
            (1, 0, "PS1: UNKNOWN, PS2: DOWN"),
        )

    def test_empty_psu_slots_hidden_while_installed_faults_warn_all_vendors(self):
        # Cisco EnvMon: notPresent (5) and absent description skipped; installed fault warns
        self.assertEqual(
            mib.parse_cisco_envmon_psu(
                {"1": b"PS1", "2": b"PS2 Not Present", "3": b"PS3"},
                {"1": 1, "2": 6, "3": 3},
            ),
            (2, 1, "PS1: ON, PS3: DOWN"),
        )

        # Cisco FRU: empty bay (offEnvOther=1 with blank model/serial) skipped -> 1/1 ON
        self.assertEqual(
            mib.parse_cisco_fru_psu(
                oper_states={"10": 2, "11": 1},
                ent_descrs={"10": b"PSU-A", "11": b"PSU-B"},
                ent_classes={"10": 6, "11": 6},
                ent_models={"10": b"PWR-C1-350WAC", "11": b""},
                ent_serials={"10": b"SN100", "11": b""},
            ),
            (1, 1, "PSU-A: ON"),
        )
        # Cisco FRU: installed fault (offEnvPower=5 or failed=8) warns -> 1/2 ON
        self.assertEqual(
            mib.parse_cisco_fru_psu(
                oper_states={"10": 2, "11": 5},
                ent_descrs={"10": b"PSU-A", "11": b"PSU-B"},
                ent_classes={"10": 6, "11": 6},
                ent_models={"10": b"PWR-C1-350WAC", "11": b"PWR-C1-350WAC"},
                ent_serials={"10": b"SN100", "11": b"SN101"},
            ),
            (2, 1, "PSU-A: ON, PSU-B: DOWN"),
        )
        # Cisco FRU: device reporting no model/serial at all still reports faults
        self.assertEqual(
            mib.parse_cisco_fru_psu(
                oper_states={"10": 2, "11": 1},
                ent_descrs={"10": b"PSU-A", "11": b"PSU-B"},
                ent_classes={"10": 6, "11": 6},
            ),
            (2, 1, "PSU-A: ON, PSU-B: DOWN"),
        )

        # Huawei hwPwrStatusTable: present=2 or 0 skipped; present=1 & state=2 warns
        self.assertEqual(
            mib.parse_huawei_psu(
                pwr_states={"0.1": 1, "0.2": 2, "0.3": 2, "0.4": 2},
                pwr_present={"0.1": 1, "0.2": 2, "0.3": 0, "0.4": 1},
                pwr_descrs={"0.1": b"PWR1", "0.2": b"PWR2", "0.3": b"PWR3", "0.4": b"PWR4"},
            ),
            (2, 1, "PWR1: ON, PWR4: DOWN"),
        )
        # Huawei hwEntityOperStatus: empty bay offline/disabled with blank model/serial skipped
        self.assertEqual(
            mib.parse_huawei_psu(
                ent_classes={"10": 6, "11": 6, "12": 6},
                ent_oper={"10": 3, "11": 4, "12": 2},
                ent_names={"10": b"PWR1", "11": b"PWR2", "12": b"PWR3"},
                ent_models={"10": b"PAC600S12-CB", "11": b"", "12": b"PAC600S12-CB"},
                ent_serials={"10": b"HW01", "11": b"", "12": b"HW03"},
            ),
            (2, 1, "PWR1: ON, PWR3: DOWN"),
        )

        # Juniper: jnxFruState=2 (empty) skipped; installed offline (8) / present (3) with fault warns
        self.assertEqual(
            mib.parse_juniper_psu(
                descrs={"2.1.0.0": b"PEM 0", "2.2.0.0": b"PEM 1", "2.3.0.0": b"PEM 2"},
                states={"2.1.0.0": 2, "2.2.0.0": 6, "2.3.0.0": 6},
                fru_states={"2.1.0.0": 6, "2.2.0.0": 2, "2.3.0.0": 8},
            ),
            (2, 1, "PEM 0: ON, PEM 2: DOWN"),
        )

        # Fortinet: fgHwSensorEntValue="Not Present" skipped; installed PSU alarm warns
        self.assertEqual(
            mib.parse_fortinet_psu(
                {"1": b"PS1", "2": b"PS2", "3": b"PS3"},
                {"1": 0, "2": 1, "3": 1},
                sensor_vals={"1": b"OK", "2": b"Not Present", "3": b"Failed"},
            ),
            (2, 1, "PS1: ON, PS3: DOWN"),
        )

        # Arista / Generic ENTITY-STATE-MIB: empty bay disabled with blank model/serial skipped; installed disabled warns
        self.assertEqual(
            mib.parse_entity_state_psu(
                ent_classes={"1": 6, "2": 6, "3": 6},
                oper_states={"1": 3, "2": 2, "3": 2},
                ent_names={"1": b"PSU1", "2": b"PSU2", "3": b"PSU3"},
                ent_models={"1": b"PWR-500AC", "2": b"", "3": b"PWR-500AC"},
                ent_serials={"1": b"AR01", "2": b"", "3": b"AR03"},
            ),
            (2, 1, "PSU1: ON, PSU3: DOWN"),
        )

    def test_asr9006_dc_optics_linecards_and_sensordie_regressions(self):
        from unittest.mock import Mock
        from domain.snmp.entities import SnmpTarget
        from infrastructure.snmp.client import UdpSnmpClient

        # Exact ASR-9006-DC screenshot case: SFPs + "ASR 9000 8-port 10GE Module" even with positive current
        fru_oper = {str(i): 2 for i in range(1, 29)}
        descrs = {str(i): b"Multirate 10GBASE-SR, SMF" for i in range(1, 10)}
        descrs.update({str(i): b"1000BASE-LX/LH SFP transceiver" for i in range(10, 20)})
        descrs.update({str(i): b"10GBASE-LR SFP+ Module for SMF" for i in range(20, 27)})
        descrs["27"] = b"ASR 9000 8-port 10GE Module"
        descrs["28"] = b"ASR9K Route Switch Processor"
        classes = {k: 9 for k in fru_oper}
        currents = {k: 500 for k in fru_oper}

        self.assertEqual(mib.parse_cisco_fru_psu(fru_oper, descrs, classes), (0, 0, ""))
        self.assertEqual(mib.cisco_power_modules(classes, descrs, {}, {}, {}, currents), {})
        self.assertTrue(
            mib.has_non_psu_detail(
                "Multirate 10GBASE-SR · SMF: ON, 1000BASE-LX/LH SFP transceiver: ON, ASR 9000 8-port 10GE Module: ON"
            )
        )
        self.assertFalse(mib.has_non_psu_detail("0/PS0/M0/SP: ON, 0/PS0/M1/SP: DOWN"))
        self.assertFalse(mib.has_non_psu_detail("PWR-2KW-DC-V2: ON, PS2: DOWN"))

        # Real Cisco PSU part numbers & 64-bit IOS XR names ARE detected cleanly
        real_oper = {"1": 2, "2": 2, "3": 8, "4": 2}
        real_models = {"1": b"A9K-3KW-AC", "2": b"NC55-PWR-3KW-AC", "3": b"NXA-PAC-650W-PE"}
        real_names = {"4": b"0/PM0"}
        self.assertEqual(
            mib.parse_cisco_fru_psu(real_oper, {}, {"1": 9, "2": 9, "3": 9, "4": 9}, ent_models=real_models, ent_names=real_names),
            (4, 3, "A9K-3KW-AC: ON, NC55-PWR-3KW-AC: ON, NXA-PAC-650W-PE: DOWN, 0/PM0: ON"),
        )

        # include_static=False does not wipe walked ent_models when matching ENTITY-STATE-MIB
        cli = UdpSnmpClient()
        cli._resolve_pinned = lambda h: h
        cli._open_socket = lambda *a: (Mock(), None)
        cli._get = lambda *a: {mib.OID_SYS_OBJECT_ID: b"1.3.6.1.4.1.9.1.1", mib.OID_SYS_DESCR: b"Cisco IOS XR Software"}
        cli._safe_get = lambda *a: {}
        tables = {
            mib.OID_ENT_PHYSICAL_CLASS: {"1": 9, "2": 9},
            mib.OID_ENT_PHYSICAL_MODEL: {"1": b"PWR-2KW-DC-V2", "2": b""},
            mib.OID_ENT_PHYSICAL_NAME: {"1": b"0/PS0/M0/SP", "2": b"0/PS0/M1/SP"},
            mib.OID_CISCO_FRU_CURRENT: {"1": 2000, "2": 0},
            mib.OID_ENT_STATE_OPER: {"1": 3, "2": 2},
        }
        cli._safe_walk = lambda *a: tables.get(a[-1], {})
        snap = cli.poll_inventory(SnmpTarget(ip="192.0.2.9", port=161, community="ro"), include_static=False)
        # Slot 2 has st=2 (disabled) and blank model/serial while slot 1 has PWR-2KW-DC-V2 -> empty bay 2 skipped!
        self.assertEqual((snap.psu_total, snap.psu_on, snap.psu_detail), (1, 1, "0/PS0/M0/SP: ON"))

        # ASR 9000 "Inlet Temperature Sensordie_Hotspot0" / "Sensordie_Fab0" silicon die sensors do not mask ambient Inlet0
        peak, detail, alert = mib.parse_entity_sensor_temp(
            types={"1": 8, "2": 8, "3": 8},
            scales={"1": 9, "2": 9, "3": 9},
            precs={"1": 1, "2": 1, "3": 1},
            values={"1": 340, "2": 630, "3": 625},
            statuses={"1": 1, "2": 1, "3": 1},
            ent_descrs={
                "1": b"Inlet0",
                "2": b"Inlet Temperature Sensordie_Hotspot0",
                "3": b"Inlet Temperature Sensordie_Fab0",
            },
            include_alert=True,
        )
        self.assertEqual((peak, detail, alert), (34, "Inlet0: 34°C", False))

    def test_cu_dist_r1_asr9006_and_multivendor_modular_slots(self):
        from unittest.mock import Mock
        from domain.snmp.entities import SnmpTarget
        from infrastructure.snmp.client import UdpSnmpClient

        # Exact CU-DIST-R1 & RU-DIST-R1 regression:
        # - 0/RSP1/CPU0 has lower entPhysicalIndex ("10") than 0/RSP0/CPU0 ("20")
        # - A9K-2T20GE-L entPhysicalDescr contains "Requires XFPs and SFPs"
        # - CISCO-RF-MIB reports RSP0 Active (state=14) and RSP1 StandbyHot (state=9)
        ent_classes = {
            "1": 3, "10": 9, "20": 9, "30": 9, "40": 9, "45": 9,
            "50": 9, "60": 9, "70": 12, "71": 12, "72": 12, "73": 12,
        }
        ent_names = {
            "1": b"Rack 0",
            "10": b"module 0/RSP1/CPU0",
            "20": b"module 0/RSP0/CPU0",
            "30": b"module 0/0/CPU0",
            "40": b"module 0/1/CPU0",
            "45": b"module 0/2/CPU0",
            "50": b"module mau TenGigE0/0/0/0",
            "60": b"module 0/PM0/SP",
            "70": b"cpu 0/RSP1/CPU0",
            "71": b"cpu 0/RSP0/CPU0",
            "72": b"cpu 0/0/CPU0",
            "73": b"cpu 0/1/CPU0",
        }
        ent_models = {
            "1": b"ASR-9006-DC",
            "10": b"A9K-RSP440-TR",
            "20": b"A9K-RSP440-TR",
            "30": b"A9K-2T20GE-L",
            "40": b"A9K-4T16GE-TR",
            "45": b"A9K-2T20GE-L",
            "50": b"SFP-10G-LR",
            "60": b"host",
        }
        ent_descrs = {
            "10": b"ASR9K Route Switch Processor 440",
            "20": b"ASR9K Route Switch Processor 440",
            "30": b"2-Port 10GE, 20-Port GE Low Queue Line Card, Requires XFPs and SFPs",
            "40": b"4x10GE, 16x1GE Packet Transport Line Card",
            "45": b"2-Port 10GE, 20-Port GE Low Queue Line Card, Requires XFPs and SFPs",
            "50": b"10GBASE-LR SFP+ Module for SMF",
            "60": b"Power-Module host",
        }
        rf_status = {
            mib.OID_CISCO_RF_UNIT_ID: 1,
            mib.OID_CISCO_RF_UNIT_STATE: 14,   # active
            mib.OID_CISCO_RF_PEER_ID: 17,
            mib.OID_CISCO_RF_PEER_STATE: 9,    # standbyHot
        }
        mod_oper = {"10": 2, "20": 2, "30": 2, "40": 2, "45": 2, "50": 2}
        self.assertEqual(
            mib.parse_cisco_slots(
                mod_oper=mod_oper, ent_classes=ent_classes, ent_names=ent_names,
                ent_descrs=ent_descrs, ent_models=ent_models, rf_status=rf_status,
                chassis_model="ASR-9006-DC",
            ),
            (
                5,
                5,
                "0/RSP0/CPU0 (Active) · A9K-RSP440-TR: OK, "
                "0/RSP1/CPU0 (Standby) · A9K-RSP440-TR: OK, "
                "0/0/CPU0 · A9K-2T20GE-L: OK, "
                "0/1/CPU0 · A9K-4T16GE-TR: OK, "
                "0/2/CPU0 · A9K-2T20GE-L: OK",
            ),
        )

        # Also test when cefcModuleOperStatus only reports 3 cards (10, 20, 40) while 30 is running in cpmCPUTotalTable and 45 has no status evidence.
        cli = UdpSnmpClient()
        cli._resolve_pinned = lambda h: h
        cli._open_socket = lambda *a: (Mock(), None)
        cli._get = lambda *a: {mib.OID_SYS_OBJECT_ID: b"1.3.6.1.4.1.9.1.1", mib.OID_SYS_DESCR: b"Cisco IOS XR Software"}
        cli._safe_get = lambda _s, _a, _ip, _t, oids: rf_status if mib.OID_CISCO_RF_UNIT_ID in oids else {}
        tables = {
            mib.OID_CISCO_MODULE_OPER: {"10": 2, "20": 2, "40": 2},
            mib.OID_ENT_PHYSICAL_CLASS: ent_classes,
            mib.OID_ENT_PHYSICAL_NAME: ent_names,
            mib.OID_ENT_PHYSICAL_MODEL: ent_models,
            mib.OID_ENT_PHYSICAL_DESCR: ent_descrs,
            mib.OID_ENT_PHYSICAL_CONTAINED_IN: {"70": 10, "71": 20, "72": 30, "73": 40},
            mib.OID_CISCO_CPU_PHYS_IDX: {"1": 70, "2": 71, "3": 72, "4": 73},
        }
        cli._safe_walk = lambda *a: tables.get(a[-1], {})
        snap = cli.poll_inventory(SnmpTarget(ip="103.28.121.136", port=161, community="ro"))
        self.assertEqual((snap.slot_total, snap.slot_on), (4, 4))
        self.assertIn("0/RSP0/CPU0 (Active) · A9K-RSP440-TR: OK", snap.slot_detail)
        self.assertIn("0/RSP1/CPU0 (Standby) · A9K-RSP440-TR: OK", snap.slot_detail)
        self.assertIn("0/0/CPU0 · A9K-2T20GE-L: OK", snap.slot_detail)
        self.assertIn("0/2/CPU0 · A9K-2T20GE-L: UNKNOWN", snap.slot_detail)

        # Standalone fixed 1U switch (C9300-48P) returns (0, 0, "") — no false slot card
        self.assertEqual(
            mib.parse_cisco_slots(
                mod_oper={"1000": 2},
                ent_classes={"1": 3, "1000": 9},
                ent_names={"1000": b"Switch 1"},
                ent_models={"1000": b"C9300-48P"},
                chassis_model="C9300-48P",
            ),
            (0, 0, ""),
        )

        # Huawei NE40E modular boards (Active/Standby MPU + SFP+ LPU, skipping empty unpopulated slot 4)
        self.assertEqual(
            mib.parse_huawei_slots(
                ent_classes={"1": 9, "2": 9, "3": 9, "4": 9},
                ent_oper={"1": 16, "2": 15, "3": 12, "4": 2},
                ent_names={"1": b"MPU 0/7", "2": b"MPU 0/8", "3": b"LPU 0/1", "4": b"LPU 0/2"},
                ent_descrs={"3": b"20-Port 10GE SFP+ Optical Interface Card"},
                ent_models={"1": b"CR5D0MPUB470", "2": b"CR5D0MPUB470", "3": b"CR5DLPUF5170", "4": b""},
                ent_standby={"1": 4, "2": 2},
                chassis_model="NE40E",
            ),
            (3, 2, "MPU 0/7 (Active) · CR5D0MPUB470: OK, MPU 0/8 (Standby) · CR5D0MPUB470: OK, LPU 0/1 · CR5DLPUF5170: DOWN"),
        )

        # Juniper MX480 Active/Standby Routing Engines & MPC Line Cards (fixed EX4300 ignored)
        self.assertEqual(
            mib.parse_juniper_slots(
                descrs={"9.1.0.0": b"Routing Engine 0", "9.2.0.0": b"Routing Engine 1", "7.1.0.0": b"FPC: MPC 3D 16x 10GE @ 0/*/*"},
                states={"9.1.0.0": 2, "9.2.0.0": 7, "7.1.0.0": 6},
                sys_descr="Juniper Networks, Inc. mx480 internet router",
            ),
            (3, 2, "Routing Engine 0 (Active): OK, Routing Engine 1 (Standby): OK, FPC: MPC 3D 16x 10GE @ 0/*/*: DOWN"),
        )
        self.assertEqual(
            mib.parse_juniper_slots(
                descrs={"9.1.0.0": b"Routing Engine 0", "7.1.0.0": b"FPC: EX4300-48T @ 0/*/*"},
                states={"9.1.0.0": 2, "7.1.0.0": 2},
                sys_descr="Juniper Networks, Inc. ex4300-48t Ethernet Switch",
            ),
            (0, 0, ""),
        )

    def test_ios_xr_asr9006_dc_rp_redundancy_psu_and_temp_fallbacks(self):
        from unittest.mock import Mock
        from domain.snmp.entities import SnmpTarget
        from infrastructure.snmp.client import UdpSnmpClient

        ent_classes = {
            "1": 3, "10": 9, "20": 9, "30": 9, "40": 9,
            "70": 12, "71": 12, "72": 12, "73": 12,
        }
        ent_names = {
            "1": b"Rack 0",
            "10": b"module 0/RSP1/CPU0",
            "20": b"module 0/RSP0/CPU0",
            "30": b"module 0/0/CPU0",
            "40": b"module 0/1/CPU0",
            "70": b"cpu 0/RSP1/CPU0",
            "71": b"cpu 0/RSP0/CPU0",
            "72": b"cpu 0/0/CPU0",
            "73": b"cpu 0/1/CPU0",
        }
        ent_models = {
            "1": b"ASR-9006-DC",
            "10": b"A9K-RSP440-TR",
            "20": b"A9K-RSP440-TR",
            "30": b"A9K-2T20GE-L",
            "40": b"A9K-2T20GE-L",
        }
        ent_descrs = {
            "10": b"ASR9K Route Switch Processor 440",
            "20": b"ASR9K Route Switch Processor 440",
            "30": b"2-Port 10GE, 20-Port GE Low Queue Line Card, Requires XFPs and SFPs",
            "40": b"2-Port 10GE, 20-Port GE Low Queue Line Card, Requires XFPs and SFPs",
        }
        contained = {"70": 10, "71": 20, "72": 30, "73": 40}
        mod_oper = {"10": 2, "20": 2, "30": 2, "40": 2}

        # 1) CISCO-ENTITY-REDUNDANCY-MIB (ceRedunMbrPhysIndex + CeRedunMbrStatus BITS standby(3)=0x10)
        cli = UdpSnmpClient()
        cli._resolve_pinned = lambda h: h
        cli._open_socket = lambda *a: (Mock(), None)
        cli._get = lambda *a: {mib.OID_SYS_OBJECT_ID: b"1.3.6.1.4.1.9.1.1", mib.OID_SYS_DESCR: b"Cisco IOS XR Software"}
        # Non-usable CISCO-RF-MIB (UnitState=1 notKnown) must NOT block fallback MIBs
        cli._safe_get = lambda _s, _a, _ip, _t, oids: (
            {mib.OID_CISCO_RF_UNIT_ID: 0, mib.OID_CISCO_RF_UNIT_STATE: 1}
            if mib.OID_CISCO_RF_UNIT_ID in oids
            else {}
        )
        tables = {
            mib.OID_CISCO_MODULE_OPER: mod_oper,
            mib.OID_ENT_PHYSICAL_CLASS: ent_classes,
            mib.OID_ENT_PHYSICAL_NAME: ent_names,
            mib.OID_ENT_PHYSICAL_MODEL: ent_models,
            mib.OID_ENT_PHYSICAL_DESCR: ent_descrs,
            mib.OID_ENT_PHYSICAL_CONTAINED_IN: contained,
            mib.OID_CISCO_REDUN_MBR_PHYS_IDX: {"1.1.0": 71, "1.1.1": 70},
            mib.OID_CISCO_REDUN_MBR_STATUS: {"1.1.0": b"\x00", "1.1.1": b"\x10"},
        }
        cli._safe_walk = lambda *a: tables.get(a[-1], {})
        snap = cli.poll_inventory(SnmpTarget(ip="103.28.123.136", port=161, community="ro"))
        self.assertIn("0/RSP0/CPU0 (Active) · A9K-RSP440-TR: OK", snap.slot_detail)
        self.assertIn("0/RSP1/CPU0 (Standby) · A9K-RSP440-TR: OK", snap.slot_detail)

        # 2) Pure SDROwner (no SystemOwner: RF, ENTITY-STATE & REDUNDANCY MIBs all empty) ->
        #    resolves Active/Standby via CISCO-PROCESS-MIB cpmProcessName GETNEXT probe!
        tables_sdr = {
            mib.OID_CISCO_MODULE_OPER: mod_oper,
            mib.OID_ENT_PHYSICAL_CLASS: ent_classes,
            mib.OID_ENT_PHYSICAL_NAME: ent_names,
            mib.OID_ENT_PHYSICAL_MODEL: ent_models,
            mib.OID_ENT_PHYSICAL_DESCR: ent_descrs,
            mib.OID_ENT_PHYSICAL_CONTAINED_IN: contained,
            mib.OID_CISCO_CPU_PHYS_IDX: {"2": 71, "18": 70, "34": 72, "50": 73},
        }
        cli._safe_walk = lambda *a: tables_sdr.get(a[-1], {})
        cli._safe_getnext = lambda _s, _a, _ip, _t, oids: [
            (f"{mib.OID_CISCO_PROC_NAME}.2.1", b"sysmgr"),
            (f"{mib.OID_CISCO_PROC_NAME}.34.1", b"sysmgr"),  # CPU 18 (Standby RSP1) has no process rows
        ]
        snap_sdr = cli.poll_inventory(SnmpTarget(ip="103.28.123.136", port=161, community="ro"))
        self.assertEqual((snap_sdr.slot_total, snap_sdr.slot_on), (4, 4))
        self.assertIn("0/RSP0/CPU0 (Active) · A9K-RSP440-TR: OK", snap_sdr.slot_detail)
        self.assertIn("0/RSP1/CPU0 (Standby) · A9K-RSP440-TR: OK", snap_sdr.slot_detail)
        self.assertIn("0/0/CPU0 · A9K-2T20GE-L: OK", snap_sdr.slot_detail)
        self.assertIn("0/1/CPU0 · A9K-2T20GE-L: OK", snap_sdr.slot_detail)

        # 3) Inline ENTITY-MIB role strings ("0/RP0/CPU0 RP(Active)" / "A9K-RSP440-TR(Standby)") avoid duplicate tags
        self.assertEqual(
            mib.parse_cisco_slots(
                mod_oper={"1": 2, "2": 2},
                ent_classes={"1": 9, "2": 9},
                ent_names={"1": b"0/RSP0/CPU0", "2": b"0/RSP1/CPU0"},
                ent_models={"1": b"A9K-RSP440-TR(Active)", "2": b"A9K-RSP440-TR(Standby)"},
            ),
            (2, 2, "0/RSP0/CPU0 (Active) · A9K-RSP440-TR: OK, 0/RSP1/CPU0 (Standby) · A9K-RSP440-TR: OK"),
        )

        # 4) ASR-9006-DC multi-level DC PEM names (0/PM0/0/SP, 0/PM0/1/SP) & class-9 PSU descr mentioning Chassis/Input
        self.assertEqual(
            mib.parse_cisco_fru_psu(
                oper_states={"101": 2, "102": 2, "103": 5},
                ent_descrs={
                    "101": b"2kW DC Power Module for ASR-9006 Chassis, 60A Input",
                    "102": b"2kW DC Power Module for ASR-9006 Chassis, 60A Input",
                    "103": b"2kW DC Power Module for ASR-9006 Chassis, 60A Input",
                },
                ent_classes={"101": 9, "102": 9, "103": 9},
                ent_names={"101": b"0/PM0/0/SP", "102": b"0/PM0/1/SP", "103": b"0/PM0/2/SP"},
                ent_models={"101": b"PWR-2KW-DC-V2", "102": b"PWR-2KW-DC-V2", "103": b"PWR-2KW-DC-V2"},
            ),
            (3, 2, "0/PM0/0/SP: ON, 0/PM0/1/SP: ON, 0/PM0/2/SP: DOWN"),
        )
        self.assertEqual(
            mib.cisco_power_modules(
                {"1": 5, "2": 6, "3": 6, "4": 9},
                {"4": b"Power-Module host"},
                {"1": b"slot 0/PM0", "2": b"power-module 0/PM0/0/SP", "3": b"power-module 0/PM0/1/SP", "4": b"module 0/PM0/0/SP"},
                {}, {}, {},
            ),
            {"2": "power-module 0/PM0/0/SP", "3": "power-module 0/PM0/1/SP"},
        )

        # 5) IOS XR CISCO-ENTITY-SENSOR-MIB temperature disambiguates per-slot Inlet0 & filters Sensordie in entPhysicalName
        peak, detail, alert = mib.parse_entity_sensor_temp(
            types={"1": 8, "2": 8, "3": 8},
            scales={"1": 9, "2": 9, "3": 9},
            precs={"1": 1, "2": 1, "3": 1},
            values={"1": 340, "2": 360, "3": 680},
            statuses={"1": 1, "2": 1, "3": 1},
            ent_descrs={"1": b"Inlet0", "2": b"Inlet0", "3": b"Temperature Sensor"},
            ent_names={
                "1": b"0/RSP0/CPU0 - Inlet0",
                "2": b"0/0/CPU0 - Inlet0",
                "3": b"0/0/CPU0 - Sensordie_Hotspot0",
            },
            include_alert=True,
        )
        self.assertEqual((peak, detail, alert), (36, "0/0/CPU0 Inlet0: 36°C, 0/RSP0/CPU0 Inlet0: 34°C", False))


if __name__ == "__main__":
    unittest.main()
