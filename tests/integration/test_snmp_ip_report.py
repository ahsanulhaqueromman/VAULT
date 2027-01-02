from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.core.management import get_commands
from django.core.cache import cache
from django.test import TestCase
from django.utils import timezone

from config import container
from domain.snmp.entities import SnmpSnapshot
from domain.snmp.ip_inventory import AddressInventory
from infrastructure.accounts.models import User
from infrastructure.devices.models import Device
from infrastructure.snmp.models import DeviceSnmp, SnmpAddress, RouteSnapshot
from infrastructure.backups.models import RecoveryPoint
from infrastructure.snmp.route_report import index_backup, publish


class SnmpReportTests(TestCase):
    url = "/api/snmp/duplicate-ips"

    def setUp(self):
        self.client.force_login(User.objects.create(username="ip-reader", role="operator"))

    def test_unbound_configurations_are_only_available_to_file_search(self):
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

    def save(self, number, address="10.1.1.1", state="up", context="", agent=None, complete_families=(4, 6), authority_incomplete=False):
        ip = f"192.0.2.{number}"
        device, _ = Device.objects.get_or_create(ip=ip, defaults={"name":f"Router-{number}", "device_type":"cisco_ios"})
        row = dict(address=address, if_index=123, interface="Port-channel10", description=f"Uplink-{number}",
                   state=state, aggregate="Port-channel10", member_count=2,
                   members=[{"name":"Gi0/1", "state":"up", "lacp":"forwarding"},
                            {"name":"Gi0/2", "state":"up", "lacp":"forwarding"}])
        snap = SnmpSnapshot(ip_inventory=AddressInventory(agent or ip, context, "ipAddressTable", (row,), complete_families, authority_incomplete))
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

    def test_multiple_interfaces_and_inventory_aliases_do_not_hide_peers(self):
        for ip in ("10.1.1.1", "2001:db8::20"):
            with self.subTest(ip=ip):
                first = self.save(1, ip)
                second = self.save(2, ip, state="down")
                # One real router has two distinct interface assignments.
                row = SnmpAddress.objects.get(device=first)
                row.pk = None
                row.if_index = 124
                row.interface = "Loopback124"
                row.save(force_insert=True)
                # An inventory alias of the first router repeats ifIndex 123.
                self.save(3, ip, agent=first.ip)
                report = self.report()
                self.assertEqual((report["total"], report["priority"]), (1, 0))
                group = report["groups"][0]
                self.assertEqual((group["agents"], group["count"], group["up"], group["up_agents"]), (2, 3, 2, 1))
                self.assertEqual(len(group["members"]), 3)
                # Filtering by an alias name still finds the complete group.
                self.assertEqual(self.report(q="Router-1")["total"], 1)
                self.assertEqual(self.report(q="Router-3")["total"], 1)
                self.assertEqual(self.report(tier="up")["total"], 1)
                self.assertEqual(self.report(tier="up")["groups"], [])
                # A second real Up router makes this a priority candidate.
                self.save(2, ip)
                prioritized = self.report(tier="up")
                self.assertEqual(prioritized["priority"], 1)
                self.assertEqual(prioritized["groups"][0]["up_agents"], 2)
                self.assertEqual(prioritized["groups"][0]["count"], 3)

    def test_alias_address_changes_are_applied_before_ip_and_subnet_filters(self):
        first = self.save(1, "10.0.0.1")
        self.save(2, "10.0.0.1")
        alias = self.save(3, "10.1.0.1", agent=first.ip)
        self.assertEqual(self.report()["total"], 0)
        self.assertEqual(self.report(subnet="10.0.0.0/24")["total"], 0)
        self.assertEqual(self.search("10.0.0.1")["count"], 1)
        self.save(2, "10.1.0.1")
        self.assertEqual(self.search("10.0.0.", suggest=True)["ips"], [])
        # A secondary address in the newest reading must survive the alias filter.
        row = SnmpAddress.objects.get(device=alias)
        row.pk = None
        row.address = "10.1.0.2"
        row.save(force_insert=True)
        scope = self.search("10.1.0.0/24")
        self.assertEqual((scope["count"], scope["devices"], scope["interfaces"]), (3, 2, 2))
        self.assertEqual(self.report(q="Router-1")["total"], 1)
        self.assertEqual(self.report(subnet="10.1.0.1")["priority"], 1)
        for query in ("Router-1", first.ip):
            scoped = self.report(q=query, subnet="10.1.0.0/24")
            self.assertEqual([g["address"] for g in scoped["groups"]], ["10.1.0.1"])
            self.assertEqual(self.report(q=query, subnet="10.0.0.0/24")["total"], 0)

    def test_duplicate_filter_canonical_hosts_and_networks(self):
        for i, address in enumerate(("10.1.1.1", "10.1.1.10", "2001:db8::1", "2001:db8::10")):
            self.save(2*i+1, address)
            self.save(2*i+2, address)
        for q, address in (("10.1.1.1", "10.1.1.1"), ("2001:0db8::0001", "2001:db8::1")):
            self.assertEqual([g["address"] for g in self.report(q=q)["groups"]], [address])
        self.assertEqual(self.report(q="2001:db8::/64")["total"], 2)
        self.assertEqual(self.report(q="Port-channel10")["total"], 4)

    def test_group_preview_includes_distinct_routers_before_secondary_ports(self):
        first = self.save(1)
        self.save(2, state="down")
        row = SnmpAddress.objects.get(device=first)
        for i in range(11):
            row.pk = None
            row.if_index += 1
            row.save(force_insert=True)
        group = self.report()["groups"][0]
        self.assertEqual(group["up_agents"], 1)
        self.assertEqual([m["device"] for m in group["members"][:2]], ["Router-1", "Router-2"])
        more = self.report(group=group["members"][0]["id"], page=99)
        self.assertEqual(more["page"], 2)
        members = group["members"] + more["groups"][0]["members"]
        self.assertEqual(len({m["id"] for m in members}), 13)

    def test_index_uses_checked_bytes_once_and_drops_mismatched_backup(self):
        device = self.save(1)
        now = timezone.now()
        with TemporaryDirectory() as folder, self.settings(BACKUP_DIR=Path(folder)):
            root = Path(folder) / "Router-1"
            root.mkdir()
            file = root / "config.txt"
            file.write_text("ip route 198.51.100.0 255.255.255.0 Null0 name Customer 192.0.2.8\n")
            point = RecoveryPoint.objects.create(device=device, ip=device.ip, folder=root.name, file=file.name,
                                                 captured_at=now, collected_at=now, state="unverified")
            with patch.object(Path, "open", autospec=True, side_effect=Path.open) as read:
                index_backup(point)
                reads = [args for args, kwargs in read.call_args_list if args[0] == file]
                self.assertEqual(reads, [(file, "rb")])
            result = self.search("198.51.100.20")
            self.assertEqual(result["rows"][0]["next_hop"], "")
            self.assertEqual(result["rows"][0]["state"], "backup")
            self.assertEqual(result["rows"][0]["relation"], "Covering route")
            file.with_suffix(".txt.sha256").write_text("0"*64 + "  config.txt\n")
            index_backup(point)
            self.assertEqual(self.search("198.51.100.20")["count"], 0)

    def test_risk_group_paging_preserves_every_match(self):
        for n in range(1, 12):
            self.save(n*2-1, f"10.0.0.{n}")
            self.save(n*2, f"10.0.0.{n}")
        first=self.report(tier="risk",page=1,size=10)
        second=self.report(tier="risk",page=2,size=10)
        self.assertEqual((first["total"],first["pages"],second["page"],first["size"]),(11,2,2,10))
        self.assertEqual(len(first["groups"]),10)
        self.assertEqual(len(second["groups"]),1)
        self.assertEqual({g["address"] for g in first["groups"]+second["groups"]},
                         {f"10.0.0.{n}" for n in range(1,12)})
        for size in (50,100):
            report=self.report(tier="risk",size=size)
            self.assertEqual((report["size"],report["pages"],len(report["groups"])),(size,1,11))
        self.assertEqual(self.client.get(self.url,{"size":1000},secure=True).status_code,400)

    def test_complete_duplicate_and_search_pages_across_sizes_and_tiers(self):
        # One poll per device, including secondary addresses and mixed risk levels.
        addresses = [f"10.22.0.{i}" for i in range(1, 114)]
        for router in (1, 2):
            device = self.save(router)
            row = SnmpAddress.objects.get(device=device)
            copies = []
            for i, address in enumerate(addresses):
                copies.append(SnmpAddress(device=device, device_ip=device.ip, agent=device.ip,
                    polled_at=row.polled_at, source=row.source, interface="Vlan1", if_index=1,
                    address=address, state="down" if router==2 and i%3==0 else "up",
                    address_status="duplicate" if i==0 and router==1 else "preferred"))
            row.delete()
            SnmpAddress.objects.bulk_create(copies)
        risk = {a for i, a in enumerate(addresses) if i==0 or i%3}
        for tier, expected in (("all", set(addresses)), ("risk", risk), ("other", set(addresses)-risk),
                               ("history", set(addresses))):
            for size in (10, 50, 100):
                seen = []
                for page in range(1, (len(expected)+size-1)//size+1):
                    result = self.report(tier=tier, subnet="10.22.0.0/24", page=page, size=size)
                    self.assertEqual(result["filtered"], len(expected))
                    self.assertEqual(result["page"], page)
                    self.assertTrue(all(len(g["members"]) == 2 for g in result["groups"]))
                    seen.extend(g["address"] for g in result["groups"])
                self.assertCountEqual(seen, expected)
        for size in (10, 20, 50, 100):
            seen = []
            for page in range(1, (226+size-1)//size+1):
                data = self.search("10.22.0.0/24", page=page, size=size, include_config=True)
                seen.extend((r["address"], r["device_ip"]) for r in data["rows"])
            self.assertCountEqual(seen, [(a, f"192.0.2.{n}") for a in addresses for n in (1, 2)])
        self.assertEqual(self.report(page=999, size=50)["page"], 3)
        first = self.report(page=1)
        self.assertEqual(first["revision"], self.report(page=2)["revision"])
        # A group can move even when the total number of duplicates stays constant.
        SnmpAddress.objects.filter(device=device, address=addresses[1]).update(state="down")
        second = self.report(page=2)
        self.assertEqual(first["total"], second["total"])
        self.assertNotEqual(first["revision"], second["revision"])

    def test_auto_refresh_coalesces_and_skips_fresh_disabled_and_recent_failures(self):
        from infrastructure.snmp import ip_refresh
        from infrastructure.scheduling.services import put_settings
        put_settings({"snmp_poll_on":"1","snmp_poll_minutes":"30"})
        fresh=self.save(1)
        stale=self.save(2)
        disabled=self.save(3)
        failed=self.save(4)
        never=Device.objects.create(ip="192.0.2.5",name="Never",device_type="cisco_ios")
        old=timezone.now()-timedelta(minutes=80)
        DeviceSnmp.objects.filter(device__in=[stale,disabled]).update(last_poll_at=old)
        SnmpAddress.objects.filter(device__in=[stale,disabled]).update(polled_at=old)
        DeviceSnmp.objects.filter(device=disabled).update(enabled=False)
        DeviceSnmp.objects.filter(device=failed).update(last_status="ERROR")
        self.assertEqual(self.client.post("/api/snmp/ip-refresh",{},content_type="application/json",secure=True).json()["status"],"queued")
        first_state=ip_refresh._state()
        self.assertEqual(self.client.post("/api/snmp/ip-refresh",{},content_type="application/json",secure=True).json()["status"],"queued")
        self.assertEqual(ip_refresh._state()["requested"],first_state["requested"])
        with patch.object(ip_refresh,"_BATCH",1):
            item=ip_refresh.claim_batch(timezone.now(),35,30)
            self.assertEqual(item["ids"],[stale.pk])
            self.assertIsNone(ip_refresh.claim_batch(timezone.now(),35,30))
            ip_refresh.finish_batch(item,1,True)
            second=ip_refresh.claim_batch(timezone.now(),35,30)
            self.assertEqual(second["ids"],[never.pk])
            ip_refresh.finish_batch(second,0,True)
        self.assertEqual(ip_refresh.status(),{"status":"complete","attempted":1,"examined":2})
        self.assertEqual(self.client.post("/api/snmp/ip-refresh",{},content_type="application/json",secure=True).json()["status"],"complete")
        self.client.force_login(User.objects.create(username="refresh-viewer",role="viewer"))
        self.assertEqual(self.client.post("/api/snmp/ip-refresh",{},content_type="application/json",secure=True).status_code,403)

    def test_empty_due_batch_finishes_pending_refresh_but_not_newer_requests(self):
        from unittest.mock import Mock
        from infrastructure.snmp import ip_refresh, services
        from infrastructure.scheduling.services import put_settings

        put_settings({"snmp_poll_on": "1", "snmp_poll_last": "0", "snmp_poll_minutes": "30"})
        ip_refresh.request()
        state = ip_refresh._state()
        ip_refresh.finish_sweep(state["requested"] - 1, 1)
        self.assertTrue(ip_refresh.pending())
        uc = Mock()
        uc.due_targets.return_value = []
        uc._ip_window.return_value = (timezone.now(), 60)
        with patch.object(services, "_build_use_cases", return_value=uc), patch.object(services.connections, "close_all"):
            services.snmp_poll_tick()
        self.assertEqual(ip_refresh.status()["status"], "complete")
        uc.due_targets.assert_not_called()

    def test_individual_due_schedule_prioritizes_oldest_and_cools_failures(self):
        from infrastructure.snmp.models import SnmpProfile
        from infrastructure.snmp.services import _regular_due_ids

        now = timezone.now()
        SnmpProfile.objects.create(name="scheduler-fixture", is_default=True)
        never = Device.objects.create(ip="192.0.2.20",name="Never",device_type="cisco_ios")
        oldest = self.save(1)
        due = self.save(2)
        fresh = self.save(3)
        first_failure = self.save(4)
        repeated_failure = self.save(5)
        disabled = self.save(6)
        failing_recent = self.save(7)
        for dev, ago in ((oldest,44),(due,16),(fresh,3),(disabled,60)):
            DeviceSnmp.objects.filter(device=dev).update(last_poll_at=now-timedelta(minutes=ago))
        for dev, ago, failed_ago in ((first_failure,6,6),(repeated_failure,6,12),(failing_recent,2,2)):
            DeviceSnmp.objects.filter(device=dev).update(last_status="FAILED",
                last_poll_at=now-timedelta(minutes=ago), failed_since=now-timedelta(minutes=failed_ago))
        DeviceSnmp.objects.filter(device=disabled).update(enabled=False)
        self.assertEqual(_regular_due_ids(now,15),[never.pk,oldest.pk,due.pk,first_failure.pk])
        # A successful manual/published reading shifts that device's own deadline.
        DeviceSnmp.objects.filter(device=oldest).update(last_poll_at=now)
        DeviceSnmp.objects.filter(device=first_failure).update(last_poll_at=now,last_status="FAILED",
            failed_since=now-timedelta(minutes=6))
        self.assertEqual(_regular_due_ids(now+timedelta(minutes=1),15),[never.pk,due.pk])
        # After another regular interval the repeatedly failed device is eligible.
        self.assertIn(repeated_failure.pk,_regular_due_ids(now+timedelta(minutes=9),15))

    def test_regular_and_refresh_targets_coalesce_without_repolling_fresh_devices(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from infrastructure.snmp import services, ip_refresh
        from infrastructure.snmp.models import SnmpProfile
        from infrastructure.scheduling.services import put_settings

        now = timezone.now()
        SnmpProfile.objects.create(name="scheduler-fixture",is_default=True)
        fresh = self.save(1)
        oldest = self.save(2)
        due = self.save(3)
        for device, ago in ((oldest,80),(due,40)):
            DeviceSnmp.objects.filter(device=device).update(last_poll_at=now-timedelta(minutes=ago))
        put_settings({"snmp_poll_on":"1","snmp_poll_minutes":"15","snmp_poll_last":str(now.timestamp())})
        ip_refresh.request()
        uc=Mock()
        uc._ip_window.return_value=(now,30)
        by_id = {d.pk:SimpleNamespace(ip=d.ip) for d in (oldest,due)}
        # The use case returns inventory order; scheduler must preserve oldest-first.
        uc.due_targets.return_value=[(due.pk,by_id[due.pk]),(oldest.pk,by_id[oldest.pk])]
        uc.repo.list_device_snmp.return_value={}
        uc.record_poll_result.return_value=SimpleNamespace(sys_name="fixture",psu_alert_open=False,
            slot_alert_open=False,temp_alert_open=False,cpu_alert_open=False,reboot_open=False)
        with self.settings(SNMP_WORKERS=5), patch.object(services,"_build_use_cases",return_value=uc), \
             patch.object(services,"batch_policy"), patch.object(services,"UdpSnmpClient"), \
             patch.object(services.device_queries,"maintenance_ids",return_value=set()), \
             patch.object(services,"close_old_connections"),patch.object(services.connections,"close_all"), \
             patch.object(services,"_poll_results",return_value=[(oldest.pk,None,"timeout","a",oldest.ip,None),(due.pk,None,"timeout","b",due.ip,None)]) as poll:
            services.snmp_poll_tick()
        uc.due_targets.assert_called_once_with([oldest.pk,due.pk])
        self.assertEqual([d for d,_ in poll.call_args.args[1]],[oldest.pk,due.pk])
        self.assertLessEqual(poll.call_args.args[2],5)
        self.assertEqual(ip_refresh.status()["attempted"],2)
        self.assertEqual(ip_refresh.status()["status"],"complete")

    def test_failed_snapshot_publication_does_not_trigger_a_network_retry_every_tick(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from infrastructure.snmp import services
        from infrastructure.scheduling.services import put_settings
        device = self.save(1)
        put_settings({"snmp_poll_on":"1","snmp_poll_minutes":"15"})
        uc = Mock()
        uc.due_targets.return_value=[(device.pk,SimpleNamespace(ip=device.ip))]
        uc.repo.list_device_snmp.return_value={}
        uc.record_poll_result.side_effect=RuntimeError("synthetic database failure")
        with patch.dict(services._UNSAVED_RETRY_AT, clear=True), \
             patch.object(services,"_regular_due_ids",return_value=[device.pk]), \
             patch.object(services,"_build_use_cases",return_value=uc), \
             patch.object(services,"batch_policy"), patch.object(services,"UdpSnmpClient"), \
             patch.object(services.device_queries,"maintenance_ids",return_value=set()), \
             patch.object(services,"close_old_connections"),patch.object(services.connections,"close_all"), \
             patch.object(services,"_poll_results",return_value=[(device.pk,None,"timeout","a",device.ip,None)]) as poll:
            services.snmp_poll_tick()
            self.assertIn(device.pk,services._UNSAVED_RETRY_AT)
            services.snmp_poll_tick()
            poll.assert_called_once()
            uc.record_poll_result.assert_called_once()

    def test_live_port_counts_and_readings_rollback_together(self):
        from infrastructure.snmp.repositories import DjangoSnmpRepository
        device = self.save(1)
        def update(*args, **kwargs):
            DeviceSnmp.objects.filter(device=device).update(sys_name="intermediate")
            return True
        with patch("infrastructure.snmp.repositories.operations.update_ports", side_effect=update):
            with self.assertRaises(ValueError):
                repo = DjangoSnmpRepository()
                scope = repo.live_scope(device.pk, device.ip)[0]
                repo.save_live_ports(device.pk, device.ip, [], timezone.now(), ("bad", 1, 1), expected_scope=scope)
        self.assertNotEqual(DeviceSnmp.objects.get(device=device).sys_name, "intermediate")

    def test_auto_refresh_disabled_respects_global_setting(self):
        from infrastructure.snmp import ip_refresh
        from infrastructure.scheduling.services import put_settings
        put_settings({"snmp_poll_on":"0"})
        self.assertEqual(self.client.post("/api/snmp/ip-refresh",{},content_type="application/json",secure=True).json()["status"],"disabled")
        self.assertFalse(ip_refresh.pending())

    def test_auto_refresh_uses_existing_bounded_worker_without_forcing_fresh_poll(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        import time
        from infrastructure.snmp import ip_refresh, services
        from infrastructure.scheduling.services import put_settings
        self.save(1)
        stale=self.save(2)
        old=timezone.now()-timedelta(minutes=80)
        DeviceSnmp.objects.filter(device=stale).update(last_poll_at=old)
        SnmpAddress.objects.filter(device=stale).update(polled_at=old)
        put_settings({"snmp_poll_on":"1","snmp_poll_minutes":"30","snmp_poll_last":str(time.time())})
        ip_refresh.request()
        uc=Mock()
        uc._ip_window.return_value=(timezone.now(),35)
        target=SimpleNamespace(ip=stale.ip)
        uc.due_targets.return_value=[(stale.pk,target)]
        uc.repo.list_device_snmp.return_value={}
        uc.record_poll_result.return_value=SimpleNamespace(sys_name="fixture",psu_alert_open=False,
             slot_alert_open=False,temp_alert_open=False,cpu_alert_open=False,reboot_open=False)
        with self.settings(SNMP_WORKERS=64), patch.object(services,"_build_use_cases",return_value=uc), \
             patch.object(services,"batch_policy"), patch.object(services,"UdpSnmpClient"), \
             patch.object(services.device_queries,"maintenance_ids",return_value=set()), \
             patch.object(services,"close_old_connections"),patch.object(services.connections,"close_all"), \
             patch.object(services,"_poll_results",return_value=[(stale.pk,None,"timeout","a",stale.ip,None)]) as poll:
            services.snmp_poll_tick()
        uc.due_targets.assert_called_once_with([stale.pk])
        self.assertLessEqual(poll.call_args.args[2],5)
        uc.record_poll_result.assert_called_once_with(stale.pk,snapshot=None,error="timeout",expected_ip=stale.ip,poll_token="a")
        self.assertEqual(ip_refresh.status()["status"],"complete")

    def test_member_paging_and_access(self):
        for n in range(1, 13):
            self.save(n)
        result = self.report()["groups"][0]
        self.assertEqual(len(result["members"]), 12)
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

    def test_destination_search_only_includes_interfaces_static_and_bgp(self):
        device = self.save(1, "100.100.0.18")
        self.save(2, "10.10.100.100")
        self.config(device, """ip prefix-list BOGON deny 100.64.0.0/10 le 32
ip route 0.0.0.0 0.0.0.0 10.252.0.145
ip route 192.0.2.0 255.255.255.0 100.100.0.1
ip route 100.100.0.0 255.255.255.0 100.100.0.1
ntp server 100.100.9.9
router bgp 64512
 address-family ipv4
  network 100.100.0.0 mask 255.255.0.0""")
        opts = dict(destinations_only=True, direction="relevance")
        data = self.search("100.100", **opts)
        self.assertEqual(data["counts"], dict(all=4, interface=2, route=1, bgp=1))
        self.assertEqual([r["kind"] for r in data["rows"]], ["route", "bgp", "interface", "interface"])
        self.assertEqual(data["rows"][0]["address"], "100.100.0.0")
        self.assertTrue(all(not {"next_hop", "details", "relation", "vendor"}.intersection(r) for r in data["rows"]))
        for kind, protocol in (("route", "Static"), ("bgp", "BGP")):
            result = self.search("100.100.", kind=kind, **opts)
            self.assertEqual([r["protocol"] for r in result["rows"]], [protocol])
            self.assertEqual(result["devices"], 1)
            self.assertTrue(all(not {"interface", "outgoing_interface"}.intersection(r) for r in result["rows"]))
        covering = self.search("100.100.0.1", kind="route", **opts)["rows"][0]
        self.assertEqual((covering["address"], covering["prefix_length"]), ("100.100.0.0", 24))
        self.assertNotIn("relation", covering)
        self.assertEqual(self.search(".0.1", **opts)["count"], 0)
        self.assertEqual(self.search("10", **opts)["count"], 1)
        self.assertEqual(self.search("2001:db8::1", **opts)["count"], 0)
        self.assertEqual(self.search("::/0", **opts)["count"], 0)
        self.assertEqual(self.search("0.0.0.0/0", kind="route", **opts)["count"], 2)
        self.assertEqual(self.search("10", suggest=True, **opts)["ips"], ["10.10.100.100"])
        self.assertEqual(set(self.search("100.100.", suggest=True, **opts)["ips"]),
                         {"100.100.0.18", "100.100.0.0/24", "100.100.0.0/16"})

    def test_destination_priority_precedes_pagination_and_allows_ip_sort(self):
        device = self.save(1, "10.10.10.99")
        self.config(device, "\n".join(f"ip route 10.10.10.{i} 255.255.255.255 192.0.2.1" for i in range(1, 13)))
        options = dict(destinations_only=True, direction="relevance")
        first = self.search("10", **options)
        second = self.search("10", page=2, **options)
        self.assertEqual((first["count"], first["pages"], first["devices"]), (13, 2, 1))
        expected = [f"10.10.10.{i}" for i in range(1, 13)] + ["10.10.10.99"]
        self.assertEqual([r["address"] for r in first["rows"] + second["rows"]], expected)
        asc = self.search("10", destinations_only=True, direction="asc")
        self.assertEqual(asc["rows"][0]["address"], "10.10.10.1")

    def test_compact_search_matches_interface_subnets_across_ipv4_and_ipv6(self):
        # Different agents sharing a subnet are not duplicate address assignments.
        a = self.save(1, "10.10.10.1", "down", context="SERVICE-DATA")
        b = self.save(2, "10.10.10.2", "up")
        unrelated = self.save(3, "10.10.11.1")
        unknown = self.save(4, "10.10.10.9")
        v6 = self.save(5, "2001:db8:1::1")
        wide = self.save(6, "198.51.100.1")
        SnmpAddress.objects.filter(device__in=[a,b,unrelated]).update(prefix_length=24)
        SnmpAddress.objects.filter(device=v6).update(prefix_length=64)
        SnmpAddress.objects.filter(device=wide).update(prefix_length=0)
        self.config(a, """ip route 0.0.0.0 0.0.0.0 192.0.2.15
ipv6 route ::/0 2001:db8:fe::1
ip route 10.10.10.2 255.255.255.255 192.0.2.15
ip route 10.10.10.0 255.255.255.0 192.0.2.15
router bgp 64512
 address-family ipv4
  network 10.10.10.0 mask 255.255.255.0
 address-family ipv6
  network 2001:db8:1::/64""")
        opt = dict(destinations_only=True, direction="relevance")
        result = self.search("10.10.10.2", **opt)
        self.assertEqual((result["counts"]["interface"], result["counts"]["route"], result["counts"]["bgp"]), (2, 2, 1))
        self.assertEqual([r["address"] for r in result["rows"]],
                         ["10.10.10.2","10.10.10.2","10.10.10.0","10.10.10.0","10.10.10.1"])
        self.assertEqual(result["rows"][0]["device_id"], b.pk)
        self.assertNotIn("subnet_match", result["rows"][0])
        related = result["rows"][-1]
        self.assertEqual((related["device_id"], related["subnet_match"], related["state"]),
                         (a.pk, "10.10.10.0/24", "down"))
        self.assertNotIn("context", related)
        self.assertEqual(self.search("10.10.10.128/25",kind="interface",**opt)["count"], 2)
        self.assertEqual(self.search("10.10.10.9",kind="interface",**opt)["count"], 3)
        self.assertEqual(self.search("10.10.12.2",**opt)["count"], 0)
        related6 = self.search("2001:db8:1::2",kind="interface",**opt)["rows"]
        self.assertEqual([(r["address"],r["subnet_match"]) for r in related6],
                         [("2001:db8:1::1","2001:db8:1::/64")])
        self.assertEqual(self.search("2001:db8:1:0:ab00::/72",kind="interface",**opt)["count"],1)
        self.assertEqual(self.search("2001:db8:2::1",**opt)["count"],0)
        self.assertEqual(self.search("10.10.",kind="interface",**opt)["count"],4)
        asc = self.search("10",**opt)["rows"]
        from ipaddress import ip_address
        self.assertEqual([ip_address(r["address"]) for r in asc],
                         sorted(ip_address(r["address"]) for r in asc))
        self.assertEqual(self.search("10.10.10.2",kind="interface")["count"],1)
        self.assertEqual(self.report()["total"],0)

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

    def test_ip_numeric_sort_across_mixed_sources_and_pages(self):
        octets=[10,2,100,1,3,11,9,4,5,6,7,8]
        devices=[self.save(i,f"100.100.0.{octet}") for i,octet in enumerate(octets,1)]
        self.config(devices[0], "ip route 100.100.0.128 255.255.255.128 192.0.2.1\n"
                    "router bgp 64512\n address-family ipv4\n  network 100.100.0.0 mask 255.255.255.128")
        expected=[f"100.100.0.{n}" for n in sorted([0,*octets,128])]
        for direction,order in (("asc",expected),("desc",list(reversed(expected)))):
            first=self.search("100.100.0",direction=direction)
            second=self.search("100.100.0",direction=direction,page=2)
            self.assertEqual(first["direction"],direction)
            self.assertEqual([r["address"] for r in first["rows"]+second["rows"]],order)
        self.assertEqual([r["address"] for r in self.search("100.100.0")["rows"]],expected[:10])
        for i,addr in enumerate(["2001:db8::10","2001:db8::2","2001:db8::1"],20):
            self.save(i,addr)
        self.assertEqual([r["address"] for r in self.search("2001:db8::/64")["rows"]],
                         ["2001:db8::1","2001:db8::2","2001:db8::10"])
        self.assertEqual([r["address"] for r in self.search("2001:db8::/64",direction="desc")["rows"]],
                         ["2001:db8::10","2001:db8::2","2001:db8::1"])
        self.assertEqual(self.client.post("/api/snmp/ip-search",{"q":"100.100.0","direction":"bad"},
            content_type="application/json",secure=True).status_code,400)

    def test_link_local_ipv6_only_appears_in_search(self):
        self.save(1, "fe80::1")
        self.save(2, "fe80::1")
        self.assertEqual(self.search("fe80::/10")["devices"], 2)
        self.assertEqual(self.report()["total"], 0)

    def test_confirmed_device_report_and_cidr_scope(self):
        a=self.save(1,"2001:db8::1")
        SnmpAddress.objects.filter(device=a).update(address_status="duplicate")
        self.save(2,"10.0.0.1")
        self.save(3,"10.0.0.1")
        report=self.report()
        self.assertEqual((report["total"],report["confirmed_total"],report["priority"]),(2,1,1))
        self.assertEqual(report["groups"][0]["address"],"2001:db8::1")
        self.assertEqual(self.report(subnet="2001:db8::/64")["groups"][0]["confirmed"],1)
        self.assertEqual(self.report(subnet="10.0.0.0/24")["confirmed_total"],0)
        self.assertEqual(self.search("2001:db8::1")["rows"][0]["address_status"],"duplicate")
        self.assertEqual(self.report(tier="confirmed")["groups"][0]["address"],"2001:db8::1")
        self.assertEqual({g["address"] for g in self.report(tier="risk")["groups"]},{"2001:db8::1","10.0.0.1"})
        self.assertEqual(self.report(tier="other")["groups"],[])
        cache.clear()
        items=self.client.get("/api/notifications",secure=True).json()["items"]
        self.assertTrue(any(i["key"]=="ip-duplicate-confirmed" and i["page"]=="ip-search" for i in items))
        self.client.force_login(User.objects.create(username="dad-viewer",role="viewer"))
        items=self.client.get("/api/notifications",secure=True).json()["items"]
        self.assertFalse(any(i.get("key","").startswith("ip-duplicate-") for i in items))

    def test_duplicate_link_local_is_only_device_reported_and_scoped(self):
        first=self.save(1,"fe80::1")
        second=self.save(2,"fe80::1")
        self.assertEqual(self.report()["total"],0)
        SnmpAddress.objects.filter(device=first).update(address_status="duplicate")
        SnmpAddress.objects.filter(device=second).update(address_status="duplicate")
        result=self.report(tier="confirmed")
        self.assertEqual(result["confirmed_total"],2)
        self.assertTrue(all(g["count"]==1 for g in result["groups"]))

    def test_compressed_backup_is_searchable_for_static_and_bgp_prefixes(self):
        from infrastructure.backups import envelope
        device=self.save(1,"198.51.100.1")
        now=timezone.now()
        with TemporaryDirectory() as folder,self.settings(BACKUP_DIR=Path(folder),
                FERNET_KEY_FILE=Path(folder)/"fixture.key", BACKUP_COMPRESSION=True):
            root=Path(folder)/"Router-1"
            root.mkdir()
            file=root/"config.txt"
            config=("! synthetic filler\n"*150+
                    "ip route 198.51.100.0 255.255.255.0 192.0.2.1 name Customer\n"
                    "router bgp 64512\n address-family ipv4\n  network 203.0.113.0 mask 255.255.255.0\n")
            raw=envelope.seal(config.encode())
            self.assertTrue(raw.startswith(envelope.COMPRESSED_MAGIC))
            file.write_bytes(raw)
            point=RecoveryPoint.objects.create(device=device,ip=device.ip,folder=root.name,file=file.name,
                        captured_at=now,collected_at=now,state="unverified")
            index_backup(point)
            self.assertEqual(self.search("198.51.100.0/24",kind="route")["rows"][0]["description"],"Customer")
            self.assertEqual(self.search("203.0.113.0/24",kind="bgp")["rows"][0]["state"],"backup")

    def test_legacy_snmp_routes_never_reappear_even_if_backup_is_invalid(self):
        device=self.save(1,"198.51.100.1")
        now=timezone.now()
        with TemporaryDirectory() as folder,self.settings(BACKUP_DIR=Path(folder)):
            root=Path(folder)/"Router-1"
            root.mkdir()
            file=root/"config.txt"
            file.write_text("interface Vlan10\n ip address 203.0.113.6 255.255.255.0\n"
                "ip route 198.51.100.0 255.255.255.0 192.0.2.1 name Saved\n"
                "ipv6 route 2001:db8::/48 2001:db8:1::1\n"
                "router bgp 64512\n address-family ipv4\n  network 203.0.113.0 mask 255.255.255.0\n")
            point=RecoveryPoint.objects.create(device=device,ip=device.ip,folder=root.name,file=file.name,
                        captured_at=now,collected_at=now,state="unverified")
            index_backup(point)
            v4=self.search("198.51.100.0/24")
            self.assertEqual(v4["count"],2)
            self.assertEqual(v4["rows"][0]["state"],"backup")
            self.assertEqual(v4["rows"][0]["protocol"],"Static")
            self.assertEqual(v4["rows"][0]["outgoing_interface"],"")
            self.assertIsNotNone(v4["rows"][0]["backup_at"])
            self.assertEqual(self.search("203.0.113.6",kind="interface")["count"],0)
            self.assertEqual(self.search("203.0.113.6",kind="bgp")["count"],1)
            self.assertEqual(self.search("2001:db8::10")["rows"][0]["state"],"backup")
            # Simulate rows already stored before the live route collector was retired.
            legacy = RouteSnapshot.objects.create(device=device, source="snmp", device_ip=device.ip,
                captured_at=now, checked_at=now, status="ready")
            from ipaddress import ip_network
            for prefix, protocol in (("198.51.100.0/24", "Static"), ("0.0.0.0/0", "Static"),
                                     ("198.51.100.128/25", "BGP"), ("2001:db8:ff::/48", "BGP")):
                net = ip_network(prefix)
                legacy.entries.create(prefix=prefix, protocol=protocol, family=net.version,
                    prefix_length=net.prefixlen, start=int(net.network_address), end=int(net.broadcast_address))
            for mode in (False, True):
                data = self.search("198.51.100.0/24", destinations_only=mode)
                self.assertEqual([r["state"] for r in data["rows"]], ["backup", "up"])
                if mode:
                    self.assertNotIn("relation", data["rows"][0])
                else:
                    self.assertEqual(data["rows"][0]["relation"], "Exact prefix")
                self.assertEqual(data["coverage"]["backup_route_devices"], 1)
                for key in ("route_missing", "route_limited", "route_devices", "route_covered"):
                    self.assertNotIn(key, data["coverage"])
                self.assertEqual(self.search("2001:db8:ff::1", kind="bgp", destinations_only=mode)["count"], 0)
                ips = self.search("198.51.100.", suggest=True, destinations_only=mode)["ips"]
                self.assertNotIn("198.51.100.128/25", ips)
            self.assertEqual(self.search("198.51.100.1",kind="default")["count"],0)
            point.state="missing";point.save()
            self.assertEqual(self.search("198.51.100.0/24",kind="route")["count"],0)
            self.assertEqual(legacy.entries.count(), 4)

    def test_backup_with_only_interface_config_does_not_count_as_route_evidence(self):
        device=self.save(1)
        now=timezone.now()
        with TemporaryDirectory() as folder,self.settings(BACKUP_DIR=Path(folder)):
            root=Path(folder)/"Router-1"
            root.mkdir()
            file=root/"config.txt"
            file.write_text("interface Gi0/1\n ip address 198.51.100.3 255.255.255.0\n")
            point=RecoveryPoint.objects.create(device=device,ip=device.ip,folder=root.name,file=file.name,
                    captured_at=now,collected_at=now,state="unverified")
            index_backup(point)
            self.assertEqual(RouteSnapshot.objects.get(device=device,source="backup").status,"ready")
            result=self.search("198.51.100.3")
            self.assertEqual(result["count"],0)
            self.assertEqual(result["coverage"]["backup_route_devices"],0)

    def test_worker_schedules_inventory_and_backup_index_but_no_route_walk(self):
        from config import background
        from infrastructure.snmp.client import UdpSnmpClient
        with (patch.object(background, "_started", False), patch.object(background, "_run_forever") as register,
              patch.object(background.threading, "Thread"), patch.object(background.connections, "close_all"),
              patch("infrastructure.backups.backup_jobs.close_stale_jobs")):
            background.start_background()
        jobs = {call.args[0] for call in register.call_args_list}
        self.assertTrue({"snmp-poll", "backup-route-index", "ip-conflicts"} <= jobs)
        self.assertNotIn("route-poll", jobs)
        self.assertFalse(hasattr(UdpSnmpClient, "poll_routes"))

    def test_missing_devices_are_exact_complement_and_explain_status(self):
        self.save(1)
        disabled=self.save(2)
        DeviceSnmp.objects.filter(device=disabled).update(enabled=False)
        stale=self.save(3)
        old=timezone.now()-timedelta(days=1)
        Device.objects.filter(pk=stale.pk).update(created_at=old-timedelta(days=1))
        DeviceSnmp.objects.filter(device=stale).update(last_poll_at=old)
        SnmpAddress.objects.filter(device=stale).update(polled_at=old)
        empty=self.save(4)
        container.snmp().record_poll_result(empty.pk,snapshot=SnmpSnapshot(),expected_ip=empty.ip)
        failed=self.save(5)
        container.snmp().record_poll_result(failed.pk,error="timeout",expected_ip=failed.ip)
        Device.objects.create(ip="192.0.2.6",name="No poll")
        coverage=self.client.get("/api/snmp/ip-coverage",secure=True).json()
        self.assertEqual((coverage["missing"],coverage["total"]),(5,6))
        reasons={row["name"]:row["reason"] for row in coverage["rows"]}
        self.assertEqual(reasons["Router-2"],"SNMP polling disabled")
        self.assertEqual(reasons["Router-3"],"IP reading outside freshness window")
        self.assertEqual(reasons["Router-4"],"SNMP poll OK; no current eligible IP-MIB addresses")
        self.assertEqual(reasons["Router-5"],"Latest SNMP poll unsuccessful")
        self.assertEqual(reasons["No poll"],"No SNMP poll recorded")
        self.assertEqual(coverage["missing"],self.report()["coverage"]["total"]-self.report()["coverage"]["devices"])
        self.client.force_login(User.objects.create(username="coverage-viewer",role="viewer"))
        self.assertEqual(self.client.get("/api/snmp/ip-coverage",secure=True).status_code,403)

    def test_search_pagination_validation_and_visibility(self):
        for n in range(1, 13):
            self.save(n, state="up" if n>10 else "down")
        self.assertEqual([r["state"] for r in self.search("10.1.1.1")["rows"][:2]], ["up", "up"])
        self.assertEqual(len(self.search("10.1.1.1", page=2)["rows"]), 2)
        self.assertEqual(len(self.search("10.1.1.1", size=20)["rows"]),12)
        def post(data):
            return self.client.post("/api/snmp/ip-search", data, content_type="application/json", secure=True)
        for data in ({"q":"999.2.3.4"}, {"q":"10.0.0.1/34"}, {"q":"::1","size":101}, {"q":"::1","page":0}):
            self.assertEqual(post(data).status_code, 400)
        self.client.force_login(User.objects.create(username="viewer", role="viewer"))
        self.assertEqual(post({"q":"10.1.1.1"}).status_code, 403)

    def config(self, device, text):
        from domain.snmp.config_inventory import inventory
        now = timezone.now()
        point, _ = RecoveryPoint.objects.update_or_create(device=device,defaults=dict(ip=device.ip,folder=device.name,
            file="config.txt",collected_at=now,captured_at=now,state="verified"))
        publish(device.pk,device.ip,"ready",list(inventory(text,device.device_type)),
                now,folder=point.folder,file=point.file)
        return point

    def test_background_ignores_backup_only_and_old_snmp_assignments(self):
        from infrastructure.snmp.ip_report import analysis_tick
        from infrastructure.snmp.models import IpAnalysis, IpConflict
        first, second = self.save(1,"100.100.1.66",state="down"), self.save(2,"10.0.1.2")
        config = "interface Port-channel10\n description Old backup\n ip address 100.100.1.66/24"
        for device in (first,second):
            self.config(device,config)
        # Reproduce the false pair: old backup and a newer SNMP poll with another IP.
        old = timezone.now()-timedelta(hours=2)
        for device in (first,second):
            Device.objects.filter(pk=device.pk).update(created_at=old-timedelta(days=1))
        RecoveryPoint.objects.update(captured_at=old,collected_at=old)
        RouteSnapshot.objects.filter(source="backup").update(captured_at=old)
        analysis_tick()
        self.assertEqual(IpAnalysis.objects.get().total,0)
        self.assertFalse(IpConflict.objects.exists())
        result = self.search("100.100.1.66",kind="interface")
        self.assertEqual(result["count"],1)
        self.assertEqual(result["rows"][0]["device_id"],first.pk)
        self.assertEqual(result["rows"][0]["state"],"down")
        self.assertEqual(result["rows"][0]["description"],"Uplink-1")
        # Even a newer config cannot manufacture an interface binding absent in SNMP.
        self.config(second,config)
        self.assertEqual(self.report()["total"],0)
        self.assertEqual(self.search("100.100.1.66")["count"],1)
        self.save(2,"100.100.1.66",state="down")
        self.assertEqual(self.report(tier="other")["groups"][0]["count"],2)
        IpAnalysis.objects.update(analyzed_at=old)
        analysis_tick()
        self.assertEqual(IpConflict.objects.get().address,"100.100.1.66")
        DeviceSnmp.objects.filter(device=second).update(last_poll_at=old)
        SnmpAddress.objects.filter(device=second).update(polled_at=old)
        self.assertEqual(self.report()["total"],0)
        self.assertEqual(self.search("100.100.1.66")["count"],1)
        IpAnalysis.objects.update(analyzed_at=old)
        analysis_tick()
        self.assertFalse(IpConflict.objects.exists())

    def test_live_groups_ignore_backup_vrf_and_shared_assignments(self):
        for number,context,state in [(1,"blue","up"),(2,"red","up")]:
            device = self.save(number,state=state)
            self.config(device, f"interface Po10\n vrf forwarding {context}\n ip address 10.1.1.1 255.255.255.0")
        self.assertEqual(self.report()["total"],1)
        result = self.search("10.1.1.1")
        self.assertEqual(result["count"],2)
        self.assertEqual({r["context"] for r in result["rows"]},{""})
        self.assertTrue(all(r["polled_at"] and not r.get("backup_at") and r["state"]=="up" for r in result["rows"]))
        self.config(device, "interface Po10\n vrf forwarding blue\n ip address 10.1.1.1/24")
        self.assertEqual(self.report()["priority"],1)
        self.save(2,state="admin-down")
        self.config(device, "interface Po10\n vrf forwarding blue\n ip address 10.1.1.1/24")
        self.assertEqual(self.report(tier="other")["groups"][0]["members"][1]["state"],"admin-down")
        self.config(device, "interface Po10\n vrf forwarding blue\n standby 1 ip 10.1.1.1")
        self.assertEqual(self.report()["total"],1)
        self.save(1,context="blue")
        self.save(2,context="red")
        self.assertEqual(self.report()["total"],0)
        self.save(2,context="blue")
        self.assertEqual(self.report()["priority"],1)
        SnmpAddress.objects.filter(device=device).update(address_status="duplicate")
        result = self.report()
        self.assertEqual((result["priority"], result["confirmed_total"]), (0,1))

    def test_compact_route_verification_tracks_recovery_state(self):
        point = self.config(self.save(1), "ip route 203.0.113.0 255.255.255.0 192.0.2.1")
        for state in ("verified", "unverified", "unknown", "missing", "mismatch"):
            point.state = state
            point.save()
            rows = self.search("203.0.113.8", destinations_only=True)["rows"]
            if state in ("missing","mismatch"):
                self.assertFalse(rows)
            else:
                self.assertEqual(rows[0]["verification"], state)

    def test_search_wildcard_range_bgp_policy_next_hop_and_nat(self):
        cfg = """ip access-list extended EDU
 5 remark Lab computers
 10 permit tcp 10.0.0.0 0.0.5.255 host 198.51.100.3 eq 443
!
object network STUDENTS
 range 203.0.113.10 203.0.113.28
!
access-list CAMPUS extended permit ip object STUDENTS any
ip prefix-list ALLOW permit 192.0.2.0/24
route-map OUT permit 10
 match ip address prefix-list ALLOW
!
router bgp 64500
 neighbor 192.0.2.1 remote-as 64501
 neighbor 192.0.2.1 description Transit
 network 192.0.2.0 mask 255.255.255.0
!
ip route 172.20.0.0 255.255.0.0 192.0.2.1 name Transit route
ip nat inside source static 192.0.2.1 198.51.100.200"""
        for i in (1,2):
            self.config(self.save(i,f"10.88.0.{i}"),cfg)
        rows = self.search("192.0.2.1",size=50)["rows"]
        self.assertEqual({r["protocol"] for r in rows},{"BGP Neighbor","BGP","Prefix List","Route Policy","Static","NAT"})
        self.assertEqual(next(r["relation"] for r in rows if r["protocol"]=="Static"),"Next hop")
        compact = self.search("192.0.2.1", kind="bgp", destinations_only=True, size=50)["rows"]
        self.assertEqual(len(compact), 4)
        neighbors = [r for r in compact if r["protocol"] == "BGP Neighbor"]
        self.assertEqual(len(neighbors), 2)
        for neighbor in neighbors:
            self.assertEqual((neighbor["address"], neighbor["prefix_length"], neighbor["description"]),
                             ("192.0.2.1", 32, "Transit"))
            self.assertEqual(neighbor["state"], "backup")
            self.assertTrue(neighbor["backup_at"])
            self.assertFalse({"details", "vendor", "relation", "next_hop"}.intersection(neighbor))
        self.assertEqual(self.search("10.0.4.5")["count"],2)
        self.assertEqual(self.search("10.0.2.5")["count"],0)
        self.assertEqual(self.search("10.0.4.0/23")["rows"][0]["description"],"Lab computers")
        self.assertEqual(self.search("203.0.113.28")["count"],4)
        self.assertEqual(self.search("203.0.113.29")["count"],0)
        SnmpAddress.objects.all().delete()
        self.assertEqual(self.report()["total"], 0)

    def test_broad_policy_refs_do_not_displace_address_specific_hits(self):
        dev = self.save(1, "100.100.0.2")
        config = """ip prefix-list DEFAULT permit 0.0.0.0/0
ip prefix-list EVERYTHING permit 0.0.0.0/0 le 32
ip prefix-list HOSTS permit 0.0.0.0/0 ge 32
ip prefix-list CAMPUS permit 100.100.0.0/24
ipv6 prefix-list V6 permit ::/0 le 128
ipv6 prefix-list V6-CAMPUS permit 2001:db8::/64
ip route 0.0.0.0 0.0.0.0 192.0.2.254
"""
        self.config(dev, config)
        data = self.search("100.100.0")
        self.assertEqual(data["count"], 2)
        self.assertEqual(data["counts"]["all"], 2)
        self.assertEqual(data["counts"]["reference"], 1)
        self.assertEqual(data["counts"]["default"], 1)
        self.assertEqual(data["counts"]["broad"], 3)
        self.assertEqual([r["address"] for r in data["rows"]], ["100.100.0.0", "100.100.0.2"])
        self.assertEqual(self.search("100.100.0", kind="reference")["count"], 1)
        broad = self.search("100.100.0", kind="broad")
        self.assertEqual(broad["count"], 3)
        relation = {r["details"]["name"]: r["relation"] for r in broad["rows"]}
        self.assertIn("does not match", relation["DEFAULT"])
        self.assertIn("matches queried prefix", relation["EVERYTHING"])
        self.assertIn("more-specific", relation["HOSTS"])
        self.assertEqual(self.search("0.0.0.0/0")["counts"]["broad"], 0)
        self.assertEqual(self.search("0.0.0.0/0", kind="reference")["count"], 4)
        self.assertEqual(self.search("2001:db8::/64")["count"], 1)
        self.assertEqual(self.search("2001:db8::/64", kind="broad")["count"], 1)
        self.assertEqual(self.report()["total"], 0)

    def test_verified_port_without_binding_never_confirms_ip(self):
        from infrastructure.devices.models import PortReading
        for i in (1,2):
            dev = self.save(i, f"10.44.0.{i}")
            self.config(dev, "interface GigabitEthernet0/1\n ip address 10.77.0.1 255.255.255.0")
            now = timezone.now()
            Device.objects.filter(pk=dev.pk).update(ports_polled_at=now)
            PortReading.objects.create(device=dev,index=22,name="Gi0/1",admin="down",oper="down",polled_at=now)
        self.assertEqual(self.search("10.77.0.1")["count"],0)
        self.assertEqual(self.search("10.77.0",suggest=True)["ips"],[])
        self.assertEqual(self.report()["total"],0)

    def test_worker_indexes_latest_only_once_and_never_changes_bytes(self):
        import gzip
        from infrastructure.backups import envelope
        from infrastructure.snmp.route_report import backup_route_tick
        device=self.save(1)
        with TemporaryDirectory() as folder,self.settings(BACKUP_DIR=Path(folder),
                FERNET_KEY_FILE=Path(folder)/"fixture.key", BACKUP_COMPRESSION=False):
            root=Path(folder)/device.name
            root.mkdir()
            for i, encode in enumerate((gzip.compress,envelope.seal),1):
                config=f"interface Lo0\n ip address 10.55.0.{i}/32\n description Lab\n"
                file=root/f"config-{i}.txt"
                raw=encode(config.encode())
                file.write_bytes(raw)
                now=timezone.now()
                RecoveryPoint.objects.update_or_create(device=device,defaults=dict(ip=device.ip,folder=root.name,
                    file=file.name,captured_at=now,collected_at=now,state="unverified"))
                with patch.object(Path,"open",autospec=True,side_effect=Path.open) as read:
                    backup_route_tick()
                    backup_route_tick()
                    self.assertEqual(self.search("10.55.0.0/24")["count"],0)
                    self.assertEqual(list(RouteSnapshot.objects.get(device=device,source="backup").entries.values_list("prefix",flat=True)),[f"10.55.0.{i}/32"])
                    self.assertEqual([args for args, _ in read.call_args_list if args[0] == file],
                                     [(file, "rb")])
                self.assertEqual(file.read_bytes(),raw)

    def test_configured_interfaces_and_suffix_matches_are_dated_and_separate(self):
        device = self.save(1, "10.20.30.7")
        self.config(device, """interface Vlan10
 ip address 10.20.30.7/24
 ip address 10.20.30.9/24 secondary
 ipv6 address 2001:db8::9/64
!
ip route 0.0.0.0 0.0.0.0 10.20.30.9
ip route 172.16.0.0/16 10.20.30.9
""")
        visible = self.search("10.20.30.7", include_config=False)
        self.assertEqual([r["kind"] for r in visible["rows"]], ["interface"])
        self.assertEqual((visible["count"], visible["counts"]["all"], visible["counts"]["interface"]), (1, 1, 1))
        self.assertEqual(self.search("2001:db8::9", include_config=False, suggest=True)["ips"], [])
        result = self.search("10.20.30.7", include_config=True)
        self.assertEqual([r["kind"] for r in result["rows"]], ["interface", "configured"])
        self.assertEqual((result["interfaces"], result["devices"]), (1, 1))
        self.assertEqual(self.search("10.20.30.9", kind="interface", include_config=True)["count"], 0)
        self.assertIn("10.20.30.9", self.search(".30.9", include_config=True, suggest=True)["ips"])
        for q in (".30.9", "30.9", "10.20.30.9"):
            result = self.search(q, include_config=True)
            self.assertEqual(result["counts"]["configured"], 1)
            self.assertEqual(result["counts"]["route"], 2)
            self.assertEqual(result["count"], 3)
        row, = self.search("2001:db8::/64", kind="configured")["rows"]
        self.assertEqual((row["address"], row["prefix_length"], row["state"]), ("2001:db8::9", 64, "backup"))
        self.assertTrue(row["backup_at"])
        self.assertIsNone(row["polled_at"])

    def test_backup_review_is_isolated_scoped_and_skips_shared_or_invalid_evidence(self):
        from infrastructure.snmp.ip_report import analysis_tick
        from infrastructure.snmp.models import IpConflict
        for i in (1, 2, 3):
            device = self.save(i, f"10.88.0.{i}")
            point = self.config(device, f"""interface Vlan1
 vrf forwarding {'red' if i == 1 else 'blue'}
 ip address 10.33.44.7/24
 ip address 10.33.44.7/24 secondary
 ipv6 address 2001:db8::7/64
 standby 1 ip 10.33.44.8
 ipv6 address fe80::7/64
!
ip route 10.55.0.0/16 Null0
access-list 10 permit host 198.51.100.10
""")
        self.assertEqual(self.report()["total"], 0)
        analysis_tick()
        self.assertFalse(IpConflict.objects.exists())
        report = self.report(tier="backup")
        self.assertEqual((report["total"], report["priority"], report["confirmed_total"]), (2, 0, 0))
        group, = self.report(tier="backup", subnet="10.33.44.0/24")["groups"]
        self.assertEqual((group["context"], group["address"], group["count"]), ("blue", "10.33.44.7", 2))
        self.assertTrue(all(m["backup_at"] and m["state"] == "backup" for m in group["members"]))
        self.assertEqual(self.report(tier="backup", subnet="2001:db8::7")["total"], 1)
        self.assertEqual(self.report(tier="backup", subnet=".44.7")["total"], 1)
        point.state = "mismatch"
        point.save()
        self.assertEqual(self.report(tier="backup")["total"], 0)

    def test_scoped_ipv6_gateway_indexes_as_address_and_outgoing_port(self):
        device = self.save(1)
        with TemporaryDirectory() as folder, self.settings(BACKUP_DIR=Path(folder)):
            point = self.config(device, "")
            root = Path(folder) / device.name
            root.mkdir()
            (root / point.file).write_text("/ipv6 route\nadd dst-address=2001:db8:1::/64 gateway=fe80::1%ether1\n")
            index_backup(point)
        row, = self.search("fe80::1", kind="route")["rows"]
        self.assertEqual((row["next_hop"], row["outgoing_interface"]), ("fe80::1", "ether1"))

    def test_failed_publication_backs_off_and_does_not_overwrite_a_new_point(self):
        from infrastructure.snmp import route_report
        devices = [self.save(n) for n in (1, 2)]
        points = [self.config(device, "") for device in devices]
        RouteSnapshot.objects.filter(source="backup").update(index_version=0)
        with TemporaryDirectory() as folder, self.settings(BACKUP_DIR=Path(folder)):
            for point in points:
                root = Path(folder) / point.folder
                root.mkdir()
                (root / point.file).write_text("interface Lo0\n ip address 10.77.22.1/32\n")
            with patch.object(route_report, "BACKUP_BATCH", 1):
                with patch.object(route_report, "publish", side_effect=ValueError("bad copy")):
                    route_report.backup_route_tick()
                route_report.backup_route_tick()
        snapshots = RouteSnapshot.objects.filter(source="backup").order_by("device_id")
        self.assertEqual(list(snapshots.values_list("status", flat=True)), ["failed", "ready"])
        RecoveryPoint.objects.filter(pk=points[1].pk).update(file="different.txt")
        route_report._record_index_failure(points[1])
        self.assertEqual(snapshots.last().status, "ready")

    def test_duplicate_at_end_of_large_compressed_backup_is_searchable(self):
        import gzip

        with TemporaryDirectory() as folder, self.settings(BACKUP_DIR=Path(folder)):
            for n in (1, 2):
                device = self.save(n)
                root = Path(folder) / device.name
                root.mkdir()
                point = self.config(device, "")
                path = root / point.file
                with gzip.open(path, "wb") as stream:
                    stream.write(b"hostname test-router\n")
                    if n == 2:
                        stream.write((b"!" + b"x" * 1022 + b"\n") * 12288)
                    stream.write(b"interface Gi0/1\n ip address 10.77.99.7 255.255.255.0\n")
                index_backup(point)
            self.assertEqual(self.search("10.77.99.7", kind="configured")["count"], 2)
            report = self.report(tier="backup", subnet="10.77.99.0/24")
            self.assertEqual([(g["address"], g["count"]) for g in report["groups"]], [("10.77.99.7", 2)])
            self.assertEqual(self.report(subnet="10.77.99.0/24")["total"], 0)

    def test_upgrade_reindexes_once_and_limits_never_publish_partial_evidence(self):
        from infrastructure.snmp.route_report import backup_route_tick
        device = self.save(1)
        with TemporaryDirectory() as folder, self.settings(BACKUP_DIR=Path(folder)):
            root = Path(folder) / device.name
            root.mkdir()
            point = self.config(device, "interface Gi0/1\n ip address 10.77.0.1/24")
            snapshot = RouteSnapshot.objects.get(device=device, source="backup")
            RouteSnapshot.objects.filter(pk=snapshot.pk).update(index_version=0)
            path = root / point.file
            path.write_text("ntp server 2001:db8::1\nip helper-address 10.77.0.2\n")
            from infrastructure.backups import repositories as storage
            with patch.object(storage, "checked_snapshot", wraps=storage.checked_snapshot) as read:
                backup_route_tick()
                backup_route_tick()
                self.assertEqual(read.call_count, 1)
                self.assertEqual(read.call_args.args, (path,))
                self.assertIn("max_stored_bytes", read.call_args.kwargs)
            row, = self.search("10.77.0.2", kind="reference")["rows"]
            self.assertEqual(row["details"], {"number": 2})
            self.assertEqual(self.search("2001:db8::1")["count"], 1)
            with patch("infrastructure.snmp.route_report.MAX_BACKUP_ROUTES", 1):
                index_backup(point)
            snapshot.refresh_from_db()
            self.assertEqual(snapshot.status, "limit-facts")
            self.assertFalse(snapshot.entries.exists())
            coverage = self.search("2001:db8::1")["coverage"]
            self.assertEqual(coverage["indexed"], 0)
            self.assertEqual(coverage["backup_index_statuses"], {"limit-facts": 1})
            self.assertEqual(coverage["unsupported"], 1)
            self.assertEqual(path.read_text(), "ntp server 2001:db8::1\nip helper-address 10.77.0.2\n")

            # Raising a deliberately low test budget recovers the same latest
            # valid file in one atomic publication, not from a stale snapshot.
            with self.settings(IP_BACKUP_MAX_FACTS=2_000_000):
                index_backup(point)
            snapshot.refresh_from_db()
            self.assertEqual(snapshot.status, "ready")
            self.assertEqual(snapshot.entries.count(), 2)

            # A new backup that has not been indexed cannot claim old coverage.
            point.file = "later.txt"
            point.save(update_fields=["file"])
            coverage = self.search("2001:db8::1")["coverage"]
            self.assertEqual(coverage["indexed"], 0)
            self.assertEqual(coverage["backup_index_statuses"], {"not-indexed": 1})
            point.state = "mismatch"
            point.save(update_fields=["state"])
            coverage = self.search("2001:db8::1")["coverage"]
            self.assertEqual(coverage["indexed"], 0)
            self.assertEqual(coverage["backup_index_statuses"], {"invalid-recovery": 1})

    def test_size_and_combined_stage_budgets_never_publish_partial_evidence(self):
        device = self.save(1)
        with TemporaryDirectory() as folder, self.settings(BACKUP_DIR=Path(folder)):
            root = Path(folder) / device.name
            root.mkdir()
            text = "interface Gi0/1\n ip address 10.77.99.7/24\nip route 192.0.2.0 255.255.255.0 10.77.99.1\n"
            point = self.config(device, text)
            path = root / point.file
            path.write_text(text)
            for setting, reason in (("IP_BACKUP_MAX_BYTES", "limit-size"),
                                    ("IP_BACKUP_STAGE_BYTES", "limit-staging")):
                with self.settings(**{setting: 8}):
                    index_backup(point)
                snapshot = RouteSnapshot.objects.get(device=device, source="backup")
                self.assertEqual(snapshot.status, reason)
                self.assertFalse(snapshot.entries.exists())
                coverage = self.search("192.0.2.1")["coverage"]
                self.assertEqual(coverage["backup_index_statuses"], {reason: 1})
                self.assertEqual(coverage["indexed"], 0)
                self.assertEqual(path.read_text(), text)
                index_backup(point)
                snapshot.refresh_from_db()
                self.assertEqual(snapshot.status, "ready")

    def test_index_retries_do_not_starve_new_backups_and_limit_failures_back_off(self):
        from infrastructure.snmp.route_report import backup_route_tick
        first, second = self.save(1), self.save(2)
        self.config(first, "ip route 10.10.0.0 255.255.0.0 Null0")
        new = self.config(second, "ip route 10.20.0.0 255.255.0.0 Null0")
        RouteSnapshot.objects.filter(device=first).update(status="limit-facts",
            checked_at=timezone.now() - timedelta(minutes=61))
        RouteSnapshot.objects.filter(device=second).delete()
        with patch("infrastructure.snmp.route_report.BACKUP_BATCH", 1), \
                patch("infrastructure.snmp.route_report.index_backup") as index:
            backup_route_tick()
            self.assertEqual(index.call_count, 1)
            self.assertEqual(index.call_args.args[0].pk, new.pk)
        RouteSnapshot.objects.filter(device=first).update(checked_at=timezone.now())
        self.config(second, "ip route 10.20.0.0 255.255.0.0 Null0")
        with patch("infrastructure.snmp.route_report.index_backup") as index:
            backup_route_tick()
            index.assert_not_called()

    def test_risk_detail_only_returns_the_requested_group(self):
        for i in (1, 2):
            device = self.save(i, f"10.33.0.{i}")
            SnmpAddress.objects.filter(device=device).update(address_status="duplicate")
        group = self.report(tier="risk")["groups"][1]
        detail = self.report(tier="risk", group=group["members"][0]["id"])
        self.assertEqual([g["address"] for g in detail["groups"]], [group["address"]])

    def change_ignore(self, status=200, **data):
        response = self.client.post(self.url, data, content_type="application/json", secure=True)
        self.assertEqual(response.status_code, status, response.content)
        return response.json()

    def test_same_size_membership_change_invalidates_paging(self):
        self.save(1)
        second = self.save(2)
        first = self.report()
        self.save(2)
        self.assertEqual(self.report()["revision"], first["revision"])
        container.snmp().record_poll_result(second.pk, error="timeout", expected_ip=second.ip)
        self.save(3)
        self.assertNotEqual(self.report()["revision"], first["revision"])

    def test_late_failed_manual_poll_cannot_erase_newer_success(self):
        from domain.shared.errors import Conflict
        from infrastructure.snmp.services import _build_use_cases

        uc = container.snmp()
        uc.create_profile({"name": "audit-safe", "community": "fixture", "is_default": True})
        device = self.save(1)
        row = dict(address="2001:db8::9", if_index=11, interface="Eth11", description="",
                   state="up", aggregate="", member_count=0, members=[])
        fresh = SnmpSnapshot(ip_inventory=AddressInventory(device.ip, "", "ipAddressTable", (row,), (6,)))

        def older_attempt(_target):
            # A concurrent automatic poll wins after an earlier manual poll
            # has started, before that earlier UDP call returns a timeout.
            other = _build_use_cases()  # separate like the periodic worker
            _, target, token = other.prepare_poll(device.pk)
            other.record_poll_result(device.pk, snapshot=fresh, expected_ip=target.ip, poll_token=token)
            raise TimeoutError("synthetic old attempt timeout")

        with patch.object(uc.client, "poll_inventory", side_effect=older_attempt):
            with self.assertRaisesRegex(Conflict, "superseded"):
                uc.poll_device(device.pk)
        cfg = DeviceSnmp.objects.get(device=device)
        self.assertEqual(cfg.last_status, "OK")
        self.assertEqual(list(SnmpAddress.objects.filter(device=device).values_list("address", flat=True)),
                         ["2001:db8::9"])
        self.assertEqual(self.search("2001:db8::9")["count"], 1)
        # The reverse completion ordering is equally unsafe: an older
        # success cannot resurrect addresses after a newer genuine failure.
        _, _, old_token = uc.prepare_poll(device.pk)
        _, _, new_token = _build_use_cases().prepare_poll(device.pk)
        uc.record_poll_result(device.pk, error="new timeout", expected_ip=device.ip, poll_token=new_token)
        with self.assertRaises(Conflict):
            uc.record_poll_result(device.pk, snapshot=fresh, expected_ip=device.ip, poll_token=old_token)
        self.assertEqual(DeviceSnmp.objects.get(device=device).last_status, "FAILED")
        self.assertFalse(SnmpAddress.objects.filter(device=device).exists())

    def test_context_change_invalidates_old_evidence_and_inflight_attempt(self):
        from domain.shared.errors import Conflict

        uc = container.snmp()
        profile = uc.create_profile({"name":"audit-v3","version":"v3","sec_level":"noAuthNoPriv",
                                     "username":"fixture","context_name":"old","is_default":True})
        unaffected = uc.create_profile({"name":"other","community":"fixture"})
        first = self.save(1, address="10.1.1.1", context="old")
        second = self.save(2, address="10.1.1.2")
        uc.assign_device_profile(second.pk, unaffected.id)
        self.save(2, address="10.1.1.2")  # current under its explicit profile
        # A notes/name-only edit must not invalidate evidence.
        post = uc.prepare_poll(first.pk)
        uc.update_profile(profile.id, {"name":"audit-v3-renamed", "notes":"display only"})
        self.assertEqual(DeviceSnmp.objects.get(device=first).poll_token, post[2])
        self.assertEqual(self.search("10.1.1.1")["count"], 1)
        uc.update_profile(profile.id, {"name":"audit-v3-renamed","context_name":"new"})
        after = DeviceSnmp.objects.get(device=first)
        self.assertIsNotNone(after.last_poll_at)  # actual collection history is retained
        self.assertFalse(after.poll_scope_valid)
        self.assertFalse(after.ip_v4_complete)
        self.assertEqual(self.search("10.1.1.1")["count"], 0)
        self.assertEqual(self.search("10.1.1.2")["count"], 1)
        with self.assertRaisesRegex(Conflict, "superseded"):
            uc.record_poll_result(first.pk, error="old context timeout", expected_ip=first.ip, poll_token=post[2])
        target = uc.prepare_poll(first.pk)
        self.assertEqual(target[1].context_name,"new")
        row = dict(address="10.1.1.3", if_index=11, interface="Eth11", description="",
                   state="up", aggregate="", member_count=0, members=[])
        snap = SnmpSnapshot(ip_inventory=AddressInventory(first.ip,"new","ipAddressTable",(row,), (4,)))
        uc.record_poll_result(first.pk, snapshot=snap, expected_ip=first.ip, poll_token=target[2])
        self.assertEqual(self.search("10.1.1.3")["count"], 1)
        # A per-device override is a separate source of scope change as well.
        _, _, token = uc.prepare_poll(first.pk)
        uc.update_device_snmp(first.pk, {"enabled":True, "version_override":"v3",
                                        "sec_level_override":"noAuthNoPriv","username_override":"fixture",
                                        "context_override":"tenant-b"})
        self.assertEqual(self.search("10.1.1.3")["count"], 0)
        with self.assertRaises(Conflict):
            uc.record_poll_result(first.pk, snapshot=snap, expected_ip=first.ip, poll_token=token)

    def test_partial_family_does_not_resolve_dual_stack_history(self):
        from infrastructure.snmp.ip_report import analysis_tick
        from infrastructure.snmp.models import IpAnalysis, IpConflictHistory

        address = "2001:db8::25"
        first = self.save(1, address)
        self.save(2, address)
        analysis_tick()
        self.assertEqual(self.report()["total"], 1)
        # The newer inventory returned authoritative IPv4 but could not
        # complete IPv6. Valid IPv4 remains available; old IPv6 is not live.
        self.save(1, "10.2.2.1", complete_families=(4,))
        IpAnalysis.objects.all().delete()
        analysis_tick()
        self.assertEqual(self.search("10.2.2.1")["count"], 1)
        self.assertEqual(self.report()["total"], 0)
        self.assertTrue(self.report()["coverage"]["pending_possible"])
        self.assertEqual(self.report(tier="pending", subnet="2001:db8::/32")["total"], 1)
        self.assertIsNone(IpConflictHistory.objects.get(address=address).resolved_at)
        coverage = self.client.get("/api/snmp/duplicate-counts?coverage=1", secure=True).json()["coverage"]
        self.assertEqual(coverage["devices"], coverage["total"])
        self.assertTrue(coverage["pending_possible"])
        # A later completed family can prove IPv6 absence, even if no
        # eligible IPv6 addresses remain.
        uc = container.snmp()
        snap = SnmpSnapshot(ip_inventory=AddressInventory(first.ip,"","ipAddressTable",(),(6,)))
        uc.record_poll_result(first.pk, snapshot=snap, expected_ip=first.ip)
        IpAnalysis.objects.all().delete()
        analysis_tick()
        self.assertFalse(self.report()["coverage"]["pending_possible"])
        self.assertEqual(self.report(tier="pending")["total"], 0)
        self.assertIsNotNone(IpConflictHistory.objects.get(address=address).resolved_at)

    def test_dashboard_does_not_claim_healthy_when_family_walk_failed_without_history(self):
        self.save(1, "10.2.2.1", complete_families=(4,), authority_incomplete=True)
        r = self.client.get("/api/snmp/duplicate-counts?coverage=1", secure=True).json()
        self.assertEqual(r["all"], 0)
        self.assertEqual(r["coverage"]["devices"], r["coverage"]["total"])
        self.assertTrue(r["coverage"]["authority_incomplete"])
        self.save(1, "10.2.2.1", complete_families=(4,))
        r = self.client.get("/api/snmp/duplicate-counts?coverage=1", secure=True).json()
        self.assertFalse(r["coverage"]["authority_incomplete"])

    def test_changed_context_never_proves_absence_in_old_scope(self):
        from infrastructure.snmp.ip_report import analysis_tick
        from infrastructure.snmp.models import IpAnalysis, IpConflictHistory

        self.save(1, context="old")
        self.save(2, context="old")
        analysis_tick()
        self.save(1, address="10.1.1.2", context="new", complete_families=(4,6))
        IpAnalysis.objects.all().delete()
        analysis_tick()
        self.assertIsNone(IpConflictHistory.objects.get(address="10.1.1.1").resolved_at)
        self.assertEqual(self.report(tier="pending")["total"], 1)
        self.assertTrue(self.report()["coverage"]["pending_possible"])

    def test_ignored_partial_pair_not_flagged_pending(self):
        from infrastructure.snmp.ip_report import analysis_tick
        from infrastructure.snmp.models import IpAnalysis

        first = self.save(1)
        second = self.save(2)
        analysis_tick()
        self.change_ignore(action="ignore", devices=[first.pk,second.pk], address="10.1.1.1")
        self.save(1, "2001:db8::2", complete_families=(6,))
        IpAnalysis.objects.all().delete()
        analysis_tick()
        self.assertFalse(self.report()["coverage"]["pending_possible"])
        self.assertEqual(self.report(tier="pending")["total"], 0)

    def test_verified_resolution_stays_closed_on_later_timeout(self):
        from infrastructure.snmp.ip_report import analysis_tick
        self.save(1)
        self.save(2)
        self.assertEqual(self.report()["total"], 1)
        device = self.save(2, address="10.1.1.3")
        analysis_tick()
        container.snmp().record_poll_result(device.pk, error="timeout", expected_ip=device.ip)
        self.assertFalse(self.report()["coverage"]["pending_possible"])
        self.assertEqual(self.report(tier="pending")["total"], 0)

    def test_history_keeps_evidence_when_a_poll_fails_and_after_recovery(self):
        from infrastructure.snmp.ip_report import analysis_tick
        from infrastructure.snmp.models import IpAnalysis, IpConflict
        first = self.save(1)
        self.save(2)
        analysis_tick()
        observed, = self.report(tier="history")["groups"]
        self.assertEqual(observed["previous_risk"], "high")
        self.assertEqual([m["device"] for m in observed["members"]], ["Router-1", "Router-2"])
        self.assertTrue(observed["last_seen"])
        container.snmp().record_poll_result(first.pk, error="timeout", expected_ip=first.ip)
        IpAnalysis.objects.all().delete()
        analysis_tick()
        self.assertEqual(self.report()["total"], 0)
        self.assertFalse(IpConflict.objects.exists())
        self.assertEqual(self.report(tier="history", subnet="10.1.1.0/24")["groups"], [observed])
        self.assertTrue(self.report()["coverage"]["pending_possible"])
        self.assertEqual(self.report(tier="pending", subnet="10.1.1.0/24")["groups"], [observed])
        self.assertEqual(self.report(tier="pending", subnet="10.2.2.0/24")["total"], 0)
        self.save(1)
        IpAnalysis.objects.all().delete()
        analysis_tick()
        self.assertEqual(self.report()["total"], 1)
        self.assertEqual(self.report(tier="history")["total"], 1)
        self.assertEqual(self.report(tier="pending")["total"], 0)

    def test_ignore_only_exact_router_pair_context_and_ip_and_restore(self):
        from infrastructure.snmp.ip_report import analysis_tick
        from infrastructure.snmp.models import IpAnalysis, IpConflict
        first = self.save(1, context="blue")
        second = self.save(2, context="blue")
        analysis_tick()
        pair = dict(action="ignore", devices=[second.pk, first.pk], context="blue", address="10.1.1.1")
        self.change_ignore(**pair)
        self.assertFalse(IpAnalysis.objects.exists())
        analysis_tick()
        self.assertFalse(IpConflict.objects.exists())
        self.assertEqual(self.report()["total"], 0)
        rule, = self.report(tier="ignored")["groups"]
        self.assertEqual(rule["address"], "10.1.1.1")
        for i in (1, 2):
            self.save(i, context="blue")
        self.assertEqual(self.report()["total"], 0)
        third = self.save(3, context="blue")
        self.assertEqual(self.report()["groups"][0]["count"], 3)
        self.change_ignore(409, **pair)
        self.save(3, "10.2.2.2")
        self.assertEqual(self.report()["total"], 0)
        SnmpAddress.objects.filter(device=second).update(address_status="duplicate")
        self.assertEqual(self.report()["confirmed_total"], 1)
        for i in (1, 2):
            self.save(i, context="red")
        self.assertEqual(self.report()["priority"], 1)
        for i in (1, 2):
            self.save(i, "10.1.1.2", context="blue")
        self.assertEqual(self.report()["priority"], 1)
        for i in (1, 2):
            self.save(i, context="blue")
        self.change_ignore(action="restore", id=rule["ignore_id"])
        self.assertEqual(self.report(tier="ignored")["total"], 0)
        self.assertEqual(self.report()["priority"], 1)
        self.change_ignore(400, **{**pair, "devices": [first.pk, first.pk]})
        self.change_ignore(400, **{**pair, "address": "10.0.0.0/8"})
        self.change_ignore(409, **{**pair, "devices": [third.pk, second.pk]})
        self.client.force_login(User.objects.create(username="ignore-viewer", role="viewer"))
        self.change_ignore(403, **pair)

    def test_only_live_pairs_can_be_ignored_and_replacement_invalidates(self):
        from infrastructure.devices.models import Replacement
        devices = [self.save(i, f"10.88.0.{i}") for i in (1, 2)]
        for device in devices:
            self.config(device, "interface Vlan2\n ipv6 address 2001:db8::9/64")
        pair = dict(action="ignore", address="2001:0db8::9", devices=[d.pk for d in devices])
        self.change_ignore(400, tier="backup", **pair)
        self.change_ignore(409, **pair)
        for i in (1,2):
            self.save(i, "2001:db8::9")
        self.change_ignore(**pair)
        self.assertEqual(self.report(tier="backup")["total"], 0)
        Replacement.objects.create(device=device, ip=device.ip, previous="A", current="B")
        self.config(device, "interface Vlan2\n ipv6 address 2001:db8::9/64")
        self.assertEqual(self.report(tier="ignored")["total"], 0)
        self.assertEqual(self.report(tier="backup")["total"], 1)

    def test_transient_visible_duplicates_survive_between_worker_passes(self):
        self.save(1)
        second = self.save(2)
        self.assertEqual(self.report()["priority"], 1)
        container.snmp().record_poll_result(second.pk, error="timeout", expected_ip=second.ip)
        self.assertEqual(self.report()["total"], 0)
        observed, = self.report(tier="history")["groups"]
        self.assertEqual((observed["address"], observed["previous_risk"]), ("10.1.1.1", "high"))
        self.assertEqual(len(observed["members"]), 2)

    def test_dashboard_dad_coverage_distinguishes_unknown_partial_and_complete(self):
        url = "/api/snmp/duplicate-counts?coverage=1"
        Device.objects.create(ip="192.0.2.99", name="Not polled", device_type="cisco_ios")
        r = self.client.get(url, secure=True).json()
        self.assertEqual((r["all"], r["risk"], r["coverage"]["devices"], r["coverage"]["total"]), (0, 0, 0, 1))
        self.assertIsNotNone(r["coverage"]["analyzed_at"])
        self.save(1)
        r = self.client.get(url, secure=True).json()
        self.assertEqual((r["coverage"]["devices"], r["coverage"]["total"]), (1, 2))
        self.save(99, "198.51.100.2")
        r = self.client.get(url, secure=True).json()
        self.assertEqual((r["coverage"]["devices"], r["coverage"]["total"]), (2, 2))

    def test_dashboard_dad_counts_match_live_filters_and_use_published_summary(self):
        from infrastructure.snmp.ip_report import analysis_tick
        from infrastructure.snmp.models import IpAnalysis, IpConflictHistory

        url = "/api/snmp/duplicate-counts"
        self.assertEqual(self.client.get(url, secure=True).json(), {"all": 0, "risk": 0})
        first = self.save(1)
        second = self.save(2)
        reported = self.save(3, "2001:db8::5")
        SnmpAddress.objects.filter(device=reported).update(address_status="duplicate")
        self.save(4, "10.88.0.4", state="down")
        self.save(5, "10.88.0.4")
        for dev in (first, second):
            self.config(dev, "interface Vlan5\n ip address 10.22.0.1/24")
        response = self.client.get(url, secure=True)
        self.assertIn("no-store", response["Cache-Control"])
        self.assertEqual(response.json(), {"all": 3, "risk": 2})
        self.assertFalse(IpConflictHistory.objects.exists())
        self.assertEqual(response.json()["risk"], self.report(tier="risk")["filtered"])
        self.assertEqual(response.json()["all"], self.report()["total"])
        analysis_tick()
        with patch("infrastructure.snmp.ip_report._compare", side_effect=AssertionError):
            self.assertEqual(self.client.get(url, secure=True).json(), response.json())
        IpAnalysis.objects.update(analyzed_at=timezone.now()-timedelta(minutes=4), total=99)
        self.assertEqual(self.client.get(url, secure=True).json(), response.json())
        self.change_ignore(action="ignore", devices=[first.pk, second.pk], address="10.1.1.1")
        self.assertEqual(self.client.get(url, secure=True).json(), {"all": 2, "risk": 1})
        self.client.force_login(User.objects.create(username="dad-dashboard-viewer", role="viewer"))
        self.assertEqual(self.client.get(url, secure=True).status_code, 403)
        self.assertNotContains(self.client.get("/dashboard", secure=True), 'id="dashDad"')
