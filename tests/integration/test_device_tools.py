"""Exercise device operations without any external SSH, SNMP or alert delivery."""
import json
import tempfile
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from django.test import RequestFactory, TestCase
from django.utils import timezone

from config import container
from core.utils import fmt_dt
from domain.shared.errors import Conflict
from domain.snmp.entities import SnmpSnapshot
from domain.snmp.mib import parse_interfaces
from infrastructure.monitoring.cache_keys import DOWN_SINCE_KEY, LATEST_KEY
from infrastructure.monitoring.ping_state import ping_cache
from infrastructure.accounts.models import User
from infrastructure.backups import repositories as storage
from infrastructure.backups.services import backup_device
from infrastructure.commandlog.models import BreakGlassLogin
from infrastructure.devices import operations, queries
from infrastructure.devices.models import Device, Favourite, PortReading, Replacement
from infrastructure.snmp.models import DeviceSnmp
from presentation.devices import views


class DeviceToolsTests(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.viewer = User.objects.create(username="observer", role="viewer")
        self.operator = User.objects.create(username="engineer", role="operator")
        self.device = Device.objects.create(ip="192.0.2.10", name="edge", device_type="cisco_ios")
        self.pk = self.device.pk
        self.snmp = container.snmp()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        override = self.settings(BACKUP_DIR=Path(temp.name), KEEP_VERSIONS=10)
        override.enable()
        self.addCleanup(override.disable)

    def post(self, view, data, user=None):
        req = self.factory.post("/api/devices/1", data, content_type="application/json")
        req.user = user or self.operator
        return view(req, self.pk)

    def poll(self, serial, ports=()):
        return self.snmp.record_poll_result(
            self.pk, SnmpSnapshot(serial_number=serial, interfaces=ports, model_name="router"),
            expected_ip=self.device.ip)

    @patch("application.commandlog.use_cases.SessionLogUseCases.active_sessions", return_value=[])
    @patch("infrastructure.monitoring.adapters.RadiusAccess.summary", return_value={})
    @patch("infrastructure.commandlog.store.DjangoRadiusLogins.namer", return_value=lambda ip: "edge")
    def test_dashboard_local_logins_split_before_counting_and_limiting(self, _namer, _summary, _sessions):
        now = timezone.now()
        users = ["_OPS_", "_SYSTEM_", "eca", "_ops_", "ECA", "_system_", "eca", "admin", "eca-admin", "_OPS_2"]
        for i, name in enumerate(users):
            BreakGlassLogin.objects.create(event_id=i+1, username=name, device_ip=self.device.ip,
                                           at=now-timedelta(minutes=i))
        admin = User.objects.create(username="noc", role="admin")
        self.client.force_login(admin)
        bg = self.client.get("/api/dashboard", secure=True).json()["break_glass"]
        self.assertEqual(bg["count"], 3)
        self.assertEqual([r["username"] for r in bg["rows"]], users[7:])
        local = bg["separate"]
        self.assertEqual(local["count"], 7)
        self.assertEqual([r["username"] for r in local["rows"]], users[:6])
        self.assertEqual((local["rows"][0]["at"], local["rows"][0]["device_id"]), (fmt_dt(now), self.pk))
        self.assertEqual(container.session_log().break_glass()["count"], 10)
        ack = self.client.post(f"/api/break-glass/{local['rows'][0]['id']}/acknowledge", {},
                               content_type="application/json", secure=True)
        self.assertEqual(ack.status_code, 200)
        self.assertEqual(container.monitoring().break_glass()["separate"]["count"], 6)
        self.client.force_login(self.viewer)
        self.assertIsNone(self.client.get("/api/dashboard", secure=True).json()["break_glass"])

    def test_dashboard_health_uses_latest_polls_without_changing_other_lists(self):
        now = timezone.now()
        DeviceSnmp.objects.create(device=self.device, enabled=True, psu_alert_open=True, last_poll_at=now-timedelta(days=1))
        for i in range(7):
            device = Device.objects.create(ip=f"192.0.2.{20+i}", name=f"sw{i}", device_type="cisco_ios")
            DeviceSnmp.objects.create(device=device, enabled=True, cpu_alert_open=True, last_poll_at=now-timedelta(minutes=i))
        newest = container.monitoring().snmp_health()
        self.assertEqual(newest["count"], 8)
        self.assertEqual([r["name"] for r in newest["rows"]], [f"sw{i}" for i in range(6)])
        self.assertEqual(self.snmp.open_health_alerts()["rows"][0]["device_id"], self.pk)

    def test_dashboard_unpolled_devices_and_viewer_pagination(self):
        devices = [
            Device.objects.create(ip=f"192.0.2.{n}", name=f"sw-{n}", device_type="cisco_ios")
            for n in range(11, 25)
        ]
        DeviceSnmp.objects.create(device=devices[0], enabled=False, last_status="FAILED")
        DeviceSnmp.objects.create(device=devices[1], last_status="OK", last_poll_at=timezone.now())
        DeviceSnmp.objects.create(device=devices[2], last_status="FAILED", last_poll_at=timezone.now()-timedelta(hours=1))
        DeviceSnmp.objects.create(device=devices[3], enabled=True)
        DeviceSnmp.objects.create(device=devices[-1], last_status="FAILED", last_poll_at=timezone.now())
        summary = self.snmp.fleet_overview()
        first = summary["unpolled"]
        self.assertEqual(summary["failed"], 2)
        self.assertEqual((first["total"], first["pages"], len(first["rows"])), (13, 2, 10))
        self.client.force_login(self.viewer)
        url = "/api/snmp/unpolled"
        second = self.client.get(url, {"page": 2}, secure=True).json()
        rows = first["rows"] + second["rows"]
        failed = [devices[-1], devices[2]]
        expected = [*failed, self.device, *devices[3:-1]]
        self.assertEqual(rows, [{"id": d.pk, "name": d.name, "ip": d.ip, "poll_failed": d in failed} for d in expected])
        self.assertEqual(self.client.get(url, {"size": 999}, secure=True).json(), first)
        self.assertEqual(self.client.get(url, {"page": "bad"}, secure=True).json(), first)
        self.assertEqual(self.client.post(url, secure=True).status_code, 405)

    def test_dashboard_only_failed_poll_identifies_device_until_recovery(self):
        self.client.force_login(self.viewer)
        self.snmp.record_poll_result(self.pk, error="Timeout")
        data = self.client.get("/api/dashboard", secure=True).json()["snmp"]
        self.assertEqual((data["failed"], data["unpolled"]["total"]), (1, 1))
        self.assertEqual(data["unpolled"]["rows"], [
            {"id": self.pk, "name": self.device.name, "ip": self.device.ip, "poll_failed": True},
        ])
        self.snmp.record_poll_result(self.pk, snapshot=SnmpSnapshot())
        data = self.client.get("/api/dashboard", secure=True).json()["snmp"]
        self.assertEqual((data["failed"], data["unpolled"]["total"]), (0, 0))

    def test_snmp_failure_clock_survives_retries_but_resets_on_recovery(self):
        self.client.force_login(self.viewer)
        url = f"/api/snmp/devices/{self.pk}"
        now = timezone.now().replace(microsecond=0)
        first = now - timedelta(days=2, minutes=15)
        monitor = container.monitoring()
        ping_cache.set(LATEST_KEY, {str(self.pk): {"up": True}}, 120)
        with patch.object(monitor, "clock", return_value=now):
            with patch.object(self.snmp, "clock", return_value=first):
                self.snmp.record_poll_result(self.pk, error="timeout")
            with patch.object(self.snmp, "clock", return_value=now):
                self.snmp.record_poll_result(self.pk, error="retry failed")
                data = self.client.get(url, secure=True).json()
                self.assertEqual(data["last_poll_at"], fmt_dt(now))
                self.assertEqual(data["outage"], dict(source="snmp", since=fmt_dt(first), seconds=173700))
                self.snmp.record_poll_result(self.pk, SnmpSnapshot())
                self.assertIsNone(self.client.get(url, secure=True).json()["outage"])
                self.snmp.record_poll_result(self.pk, error="new outage")
                self.assertEqual(self.client.get(url, secure=True).json()["outage"]["seconds"], 0)
                self.snmp.reset_device_snapshot(self.pk)
                self.assertIsNone(DeviceSnmp.objects.get(device_id=self.pk).failed_since)
                self.snmp.record_poll_result(self.pk, error="timeout")
                self.assertIsNone(self.snmp.update_device_snmp(self.pk, {"enabled": False}).failed_since)
                self.assertIsNone(self.client.get(url, secure=True).json()["outage"])

    def test_ping_down_uses_current_monitor_not_poll_time_or_stale_cache(self):
        self.client.force_login(self.viewer)
        url = f"/api/snmp/devices/{self.pk}"
        now = timezone.now().replace(microsecond=0)
        first = now - timedelta(hours=30)
        monitor = container.monitoring()
        latest = {str(self.pk): {"up": False}}
        ping_cache.set(LATEST_KEY, latest, 120)
        ping_cache.set(DOWN_SINCE_KEY, {str(self.pk): first.timestamp()}, 120)
        with patch.object(monitor, "clock", return_value=now):
            with self.assertNumQueries(1):
                self.assertEqual(monitor.pings.device_state(self.pk), (False, first.timestamp()))
            self.assertEqual(self.client.get(url, secure=True).json()["outage"],
                             dict(source="ping", since=fmt_dt(first), seconds=108000))
            ping_cache.set(LATEST_KEY, latest, -1)
            self.assertIsNone(self.client.get(url, secure=True).json()["outage"])
            ping_cache.set(LATEST_KEY, latest, 120)
            ping_cache.delete(DOWN_SINCE_KEY)
            self.assertEqual(self.client.get(url, secure=True).json()["outage"],
                             dict(source="ping", since="", seconds=None))
            ping_cache.set(LATEST_KEY, {str(self.pk): {"up": True}}, 120)
            self.assertIsNone(self.client.get(url, secure=True).json()["outage"])

    def test_partial_snmp_health_and_port_counts_survive_persistence(self):
        self.snmp.record_poll_result(self.pk, SnmpSnapshot(
            slot_total=1, slot_on=1, slot_detail="RSP0: OK, RSP1 (Standby): UNKNOWN",
            psu_detail="PSU: UNKNOWN", port_count=8, ports_up=3, ports_other=4))
        self.client.force_login(self.viewer)
        data = self.client.get(f"/api/snmp/devices/{self.pk}", secure=True).json()
        self.assertEqual((data["ports_up"], data["ports_down"], data["ports_other"]), (3, 1, 4))
        self.assertFalse(data["psu_alert_open"] or data["slot_alert_open"])
        self.assertIn("UNKNOWN", data["slot_detail"])
        self.assertEqual(data["psu_detail"], "PSU: UNKNOWN")
        summary = self.snmp.fleet_overview()
        self.assertEqual((summary["ports_total"], summary["ports_down"], summary["ports_other"]), (8, 1, 4))

    def test_snmp_fleet_excludes_failed_readings_but_keeps_last_known_alarm(self):
        now = timezone.now()
        DeviceSnmp.objects.create(device=self.device, enabled=True, last_status="OK", last_poll_at=now,
                                  psu_total=3, psu_on=2, port_count=20, ports_up=17,
                                  cpu_percent=95, temperature_c=65, psu_alert_open=True, slot_alert_open=True,
                                  slot_total=2, slot_on=1, slot_detail="0/RSP1/CPU0: DOWN, 0/0/CPU0: OK")
        other = Device.objects.create(ip="192.0.2.21", name="healthy", device_type="cisco_ios")
        DeviceSnmp.objects.create(device=other, enabled=True, last_status="OK", last_poll_at=now,
                                  psu_total=2, psu_on=2, port_count=8, ports_up=7, cpu_percent=25, temperature_c=40)
        before = self.snmp.fleet_overview()
        self.assertEqual((before["psu_total"], before["ports_total"]), (5, 28))
        self.snmp.record_poll_result(self.pk, error="Timeout")
        self.client.force_login(self.viewer)
        data = self.client.get("/api/dashboard", secure=True).json()
        summary = data["snmp"]
        self.assertEqual((summary["failed"], summary["ok"]), (1, 1))
        self.assertEqual((summary["psu_total"], summary["psu_on"], summary["ports_total"], summary["ports_up"]), (2, 2, 8, 7))
        self.assertEqual((summary["max_cpu_percent"], summary["max_temp_c"]), (25, 40))
        old = DeviceSnmp.objects.get(device=self.device)
        self.assertEqual((old.psu_total, old.cpu_percent, old.slot_alert_open), (3, 95, True))
        row = next(r for r in data["attention"]["snmp_health"]["rows"] if r["device_id"] == self.pk)
        self.assertEqual(row["last_status"], "FAILED")
        self.assertIn("0/RSP1/CPU0: DOWN", row["slot_detail"])
        notice = next(r for r in self.client.get("/api/notifications?fresh=1", secure=True).json()["items"]
                      if r["key"] == "snmp-health")
        self.assertIn("0/RSP1/CPU0: DOWN", notice["detail"])
        self.assertIn("last-known values", notice["detail"])
        self.snmp.record_poll_result(self.pk, snapshot=SnmpSnapshot(psu_total=3, psu_on=3, port_count=20, ports_up=18,
                                    cpu_percent=30, temperature_c=42, slot_total=2, slot_on=2))
        recovered = self.snmp.fleet_overview()
        self.assertEqual((recovered["failed"], recovered["psu_total"], recovered["ports_total"]), (0, 5, 28))

    def test_huawei_stack_members_persist_and_alert_through_existing_dashboard_bell(self):
        def poll(members, serial="STACKMASTER123", **kwargs):
            return self.snmp.record_poll_result(
                self.pk, snapshot=SnmpSnapshot(
                    model_name="S5735-L48P4XE-A-V2", serial_number=serial, stack_checked=True,
                    stack_members=members, stack_table="modern", **kwargs),
                expected_ip=self.device.ip)
        both = {"0": "Master", "1": "Standby"}
        poll(both)
        poll(both)
        self.client.force_login(self.viewer)
        api = f"/api/snmp/devices/{self.pk}"
        reply = self.client.get(api, secure=True)
        self.assertEqual(reply.status_code, 200)
        snmp = reply.json()
        self.assertEqual(snmp["stack_members"], [{"id": 0, "role": "Master", "missing": False},
                                                 {"id": 1, "role": "Standby", "missing": False}])
        switched = poll({"0": "Standby", "1": "Master"}, serial="STACKMASTER456")
        self.assertEqual((switched.slot_total, switched.slot_on, switched.slot_alert_open), (2, 2, False))
        self.assertFalse(Replacement.objects.filter(device=self.device).exists())
        self.assertEqual(DeviceSnmp.objects.get(device=self.device).stack_inventory["members"]["1"]["role"], "Master")
        poll({"1": "Master"}, serial="STACKMASTER456")
        data = self.client.get("/api/dashboard", secure=True).json()
        row = next(r for r in data["attention"]["snmp_health"]["rows"] if r["device_id"] == self.pk)
        self.assertEqual((row["slot_total"], row["slot_on"], row["slot_alert_open"], row["stack_status"]), (2, 1, True, "OK"))
        self.assertIn("Stack member 0 (Standby): DOWN", row["slot_detail"])
        notice = next(r for r in self.client.get("/api/notifications?fresh=1", secure=True).json()["items"]
                      if r["key"] == "snmp-health")
        self.assertIn("Stack member 0 (Standby): DOWN", notice["detail"])
        poll(None, serial="STACKMASTER456", slot_total=1, slot_on=1, slot_detail="MPU0: ON")
        self.assertEqual(self.client.get(api, secure=True).json()["stack_status"], "UNAVAILABLE")
        notice = next(r for r in self.client.get("/api/notifications?fresh=1", secure=True).json()["items"]
                      if r["key"] == "snmp-health")
        self.assertIn("last-known stack state", notice["detail"])
        self.snmp.record_poll_result(self.pk, error="timeout")
        failed = DeviceSnmp.objects.get(device=self.device)
        self.assertEqual((failed.slot_total, failed.slot_on, failed.slot_alert_open), (2, 1, True))
        poll(both, serial="STACKMASTER123")
        recovered = DeviceSnmp.objects.get(device=self.device)
        self.assertEqual((recovered.slot_total, recovered.slot_on, recovered.slot_alert_open), (2, 2, False))
        self.assertFalse(Replacement.objects.filter(device=self.device).exists())

    def test_css_presence_member_visibility_warning_in_existing_api_dashboard_and_bell(self):
        def poll(members, table="css-presence"):
            return self.snmp.record_poll_result(
                self.pk, snapshot=SnmpSnapshot(
                    model_name="S5735-L48P4XE-A-V2", stack_checked=True,
                    stack_members=members, stack_table=table),
                expected_ip=self.device.ip)

        both = {"1": "", "2": ""}
        poll(both)
        poll(both)
        self.client.force_login(self.viewer)
        api = f"/api/snmp/devices/{self.pk}"
        snmp = self.client.get(api, secure=True).json()
        self.assertEqual(snmp["stack_source"], "css-presence")
        self.assertEqual(snmp["stack_members"], [{"id": 1, "role": "", "missing": False},
                                                 {"id": 2, "role": "", "missing": False}])
        self.assertEqual(snmp["slot_detail"], "CSS frame 1: PRESENT, CSS frame 2: PRESENT")
        self.assertFalse(snmp["slot_alert_open"])
        poll({"1": ""})
        rows = self.client.get("/api/dashboard", secure=True).json()["attention"]["snmp_health"]["rows"]
        row = next(r for r in rows if r["device_id"] == self.pk)
        self.assertEqual((row["stack_source"], row["slot_on"], row["slot_alert_open"]), ("css-presence", 1, True))
        self.assertIn("CSS frame 2: MISSING", row["slot_detail"])
        notice = next(r for r in self.client.get("/api/notifications?fresh=1", secure=True).json()["items"]
                      if r["key"] == "snmp-health")
        self.assertEqual(notice["severity"], "warning")
        self.assertIn("CSS frame 2: MISSING", notice["detail"])
        self.assertIn("physical health not reported", notice["detail"])
        self.assertNotIn("DOWN", notice["detail"])
        poll(None)
        self.assertEqual(self.client.get(api, secure=True).json()["stack_status"], "UNAVAILABLE")
        self.assertTrue(DeviceSnmp.objects.get(device=self.device).slot_alert_open)
        poll({"1": "Master", "2": "Standby"}, table="legacy")
        self.assertEqual(self.client.get(api, secure=True).json()["stack_status"], "UNAVAILABLE")
        self.assertTrue(DeviceSnmp.objects.get(device=self.device).slot_alert_open)
        poll(both)
        self.assertFalse(DeviceSnmp.objects.get(device=self.device).slot_alert_open)

    def test_css_presence_visibility_warning_does_not_send_hardware_fault_email(self):
        from unittest.mock import Mock
        from infrastructure.snmp import services

        target = SimpleNamespace(ip=self.device.ip)
        saved = SimpleNamespace(sys_name="switch", stack_source="css-presence", slot_alert_open=True,
                                psu_alert_open=False, temp_alert_open=False, cpu_alert_open=False, reboot_open=False)
        uc = Mock()
        uc.due_targets.return_value = [(self.pk, target)]
        uc.repo.list_device_snmp.return_value = {}
        uc.record_poll_result.return_value = saved
        config = {"snmp_poll_on": "1", "snmp_poll_minutes": "30", "snmp_poll_last": "0",
                  "snmp_health_alert": "1", "snmp_reboot_alert": "1"}
        # Exercise the notification branch, never run the polling workers or
        # close TestCase's transaction connection.
        with patch.object(services, "get_setting", side_effect=lambda key: config.get(key)), \
             patch.object(services, "_build_use_cases", return_value=uc), \
             patch.object(services, "_regular_due_ids", return_value=[self.pk]), \
             patch.object(services, "put_settings"), patch.object(services, "batch_policy"), \
             patch.object(services.device_queries, "maintenance_ids", return_value=set()), \
             patch.object(services, "close_old_connections"), patch.object(services.connections, "close_all"), \
             patch.object(services, "_poll_results", return_value=[(self.pk, None, "", "a", self.device.ip, None)]), \
             patch.object(services, "send_alert") as email:
            services.snmp_poll_tick()
        email.assert_not_called()
        uc.record_poll_result.assert_called_once()

    @patch("infrastructure.commandlog.store.DjangoRadiusLogins.namer", return_value=lambda ip: "edge")
    def test_device_reported_optical_alarm_reaches_dashboard_and_bell(self, _namer):
        from domain.commandlog import hardware_alarms
        from infrastructure.commandlog.services import record_alarms
        from infrastructure.commandlog.models import HardwareAlarm

        def event(message):
            return {**hardware_alarms.parse(message), "device_ip": self.device.ip, "at": timezone.now()}
        rx = event("%SFF8472-3-THRESHOLD_VIOLATION: Gi1/0/1: Rx power high warning; Operating value: -2.7 dBm, Threshold value: -3.0 dBm.")
        tx = event("%SFF8472-3-THRESHOLD_VIOLATION: Gi1/0/1: Tx power high alarm; Operating value: 2.1 dBm, Threshold value: 1.0 dBm.")
        with patch("infrastructure.commandlog.services.send_alert") as email:
            record_alarms([rx, rx, tx])
            email.assert_not_called()
        self.assertEqual(HardwareAlarm.objects.filter(kind="optical", cleared_at__isnull=True).count(), 2)
        self.client.force_login(self.viewer)
        dashboard = self.client.get("/api/dashboard", secure=True).json()
        rows = dashboard["attention"]["hardware"]["rows"]
        self.assertEqual({r["part"] for r in rows if r["kind"] == "optical"}, {"Gi1/0/1 RX high", "Gi1/0/1 TX high"})
        bell = self.client.get("/api/notifications?fresh=1", secure=True).json()
        notice = next(r for r in bell["items"] if r["key"] == "hardware-optical")
        self.assertEqual(notice["count"], 2)
        self.assertIn("Gi1/0/1 RX high", notice["detail"])
        self.assertFalse(any(r["kind"] == "optical" for r in bell["ringing"]["rows"]))
        record_alarms([event("%SFF8472-3-THRESHOLD_CLEAR: Gi1/0/1: Rx power high warning")])
        self.assertEqual(list(HardwareAlarm.objects.filter(kind="optical", cleared_at__isnull=True).values_list("part", flat=True)),
                         ["Gi1/0/1 TX high"])

    def test_personal_favourites_are_idempotent_and_removed_with_device(self):
        for _ in range(2):
            self.assertEqual(self.post(views.pin_device, {"enabled": True}, self.viewer).status_code, 200)
        self.assertEqual(len(operations.overview(self.viewer.pk)["pins"]), 1)
        self.assertEqual(operations.overview(self.operator.pk)["pins"], [])
        self.assertEqual(self.post(views.pin_device, {"enabled": "false"}).status_code, 400)
        self.device.delete()
        self.assertFalse(Favourite.objects.exists())

    def test_maintenance_authorization_expiry_and_alarms(self):
        self.assertEqual(self.post(views.maintenance, {"minutes": 60}, self.viewer).status_code, 403)
        self.assertEqual(self.post(views.maintenance, {"minutes": -1}).status_code, 400)
        DeviceSnmp.objects.create(device=self.device, enabled=True, cpu_alert_open=True)
        Device.objects.filter(pk=self.pk).update(last_status="FAILED")
        self.assertEqual(self.post(views.maintenance, {"minutes": 15}).status_code, 200)
        self.assertEqual(queries.failing_devices(), [])
        self.assertEqual(self.snmp.repo.list_open_health_alerts()[1], 0)
        self.assertIn(self.pk, operations.muted_ids())
        req = self.factory.get("/api/device-tools")
        req.user = self.viewer
        self.device.refresh_from_db()
        item = json.loads(views.device_tools(req).content)["maintenance"][0]
        self.assertEqual(item["maintenance_until"], fmt_dt(self.device.maintenance_until))
        Device.objects.filter(pk=self.pk).update(maintenance_until=timezone.now()-timedelta(seconds=1))
        self.assertEqual(len(queries.failing_devices()), 1)
        self.assertEqual(self.snmp.repo.list_open_health_alerts()[1], 1)
        self.assertEqual(self.post(views.maintenance, {"minutes": 0}).status_code, 200)

    @patch("core.alerts.send_alert")
    @patch("infrastructure.backups.backup_jobs.start_job", return_value="queued")
    def test_serial_change_dispatches_once_and_can_be_acknowledged(self, start, alert):
        with self.captureOnCommitCallbacks(execute=True):
            for value in ("ABC123", "", "unknown", "00000000", "ABC123", "NEW456", "NEW456"):
                self.poll(value)
        event = Replacement.objects.get()
        self.assertEqual((event.previous, event.current, event.dispatch), ("ABC123", "NEW456", "queued"))
        start.assert_called_once()
        self.assertEqual([d.id for d in start.call_args.args[0]], [self.pk])
        self.assertEqual(start.call_args.kwargs["reason"], "device-replaced")
        alert.assert_called_once()
        req = self.factory.post("/ack")
        req.user = self.viewer
        self.assertEqual(views.acknowledge_replacement(req, self.pk, event.pk).status_code, 403)
        req.user = self.operator
        self.assertEqual(views.acknowledge_replacement(req, self.pk, event.pk).status_code, 200)
        self.assertEqual(operations.overview(self.viewer.pk)["replacements"], [])

    @patch("core.alerts.send_alert")
    @patch("infrastructure.backups.backup_jobs.threading.Thread")
    def test_replacement_during_maintenance_still_queues_if_busy(self, thread, alert):
        from infrastructure.backups.models import BackupJob
        from infrastructure.scheduling.selectors import get_id_list
        BackupJob.objects.create(pk="active", total=1)
        operations.maintenance(self.pk, 30)
        with self.captureOnCommitCallbacks(execute=True):
            self.poll("initial")
            self.poll("changed")
        self.assertEqual(get_id_list("queued_backup_device_ids"), [self.pk])
        self.assertEqual(Replacement.objects.get().dispatch, "queued")
        self.assertEqual(operations.overview(self.viewer.pk)["replacements"], [])
        alert.assert_not_called()
        thread.assert_not_called()
        operations.maintenance(self.pk, 0)
        self.assertEqual(len(operations.overview(self.viewer.pk)["replacements"]), 1)

    def test_old_ip_cannot_trigger_replacement(self):
        self.poll("SN001")
        Device.objects.filter(pk=self.pk).update(ip="192.0.2.99")
        with self.assertRaises(Conflict):
            self.poll("SN002")
        self.assertFalse(Replacement.objects.exists())

    @patch("infrastructure.backups.ssh_client.fetch_config")
    def test_replacement_keeps_history_and_forces_one_identical_snapshot(self, fetch):
        fetch.return_value = SimpleNamespace(hostname="edge", text="hostname edge\ninterface Gi0/1\nend\n")
        device = queries.get_device(self.pk)
        def run():
            return backup_device(device, preflight={"approved_ip": device.ip, "ping": {"up": True}})["status"]

        self.assertEqual(run(), "SUCCESS")
        self.assertEqual(run(), "UNCHANGED")
        self.poll("old")
        self.poll("new")
        self.assertEqual(run(), "SUCCESS")
        self.assertIsNotNone(Replacement.objects.get().snapshot_at)
        self.assertEqual(run(), "UNCHANGED")
        self.assertEqual(len(storage.versions(storage.device_folder("edge"))), 2)

    def test_port_search_is_case_insensitive_and_discards_old_hardware(self):
        ports = parse_interfaces({"name": {"1": b"Gi0/0"}, "alias": {"1": b"DUET uplink"},
                                  "admin": {"1": 1}, "oper": {"1": 2}})
        self.poll("old", tuple(ports))
        req = self.factory.get("/api/ports", {"q": "duet"})
        req.user = self.viewer
        data = json.loads(views.search_ports(req).content)
        self.assertEqual(data["indexed"], 1)
        self.assertEqual(data["rows"][0]["oper"], "down")
        self.assertEqual(data["rows"][0]["polled_at"], fmt_dt(PortReading.objects.get().polled_at))
        self.assertEqual(len(operations.search_ports("192.0.2", 0)["rows"]), 1)
        self.poll("old")
        self.assertEqual(PortReading.objects.count(), 1)
        self.poll("new")
        self.assertFalse(PortReading.objects.exists())

    def test_unchanged_poll_updates_search_time_without_port_writes(self):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        ports = parse_interfaces({"name": {"1": b"Gi0/1", "2": b"Gi0/2"}})
        now = timezone.now()
        operations.update_ports(self.pk, self.device.ip, ports, now)
        later = now + timedelta(minutes=15)
        with CaptureQueriesContext(connection) as captured:
            operations.update_ports(self.pk, self.device.ip, ports, later)
        writes = [q["sql"] for q in captured if PortReading._meta.db_table in q["sql"]
                  and q["sql"].startswith(("DELETE", "UPDATE", "INSERT"))]
        self.assertEqual(writes, [])
        self.assertEqual(operations.search_ports("Gi0", 0)["rows"][0]["polled_at"], later)
        self.assertFalse(operations.update_ports(self.pk, self.device.ip, ports[:1], now))
        self.assertEqual(PortReading.objects.count(), 2)

    def test_index_delta_keeps_ids_and_removes_only_missing_ports(self):
        first = parse_interfaces({"name": {"1": b"A", "2": b"B", "3": b"C"}})
        second = parse_interfaces({"name": {"1": b"A", "2": b"new", "4": b"D"}})
        now = timezone.now()
        operations.update_ports(self.pk, self.device.ip, first, now)
        original = dict(PortReading.objects.values_list("index", "pk"))
        operations.update_ports(self.pk, self.device.ip, second, now + timedelta(minutes=1))
        saved = {p.index: p for p in PortReading.objects.all()}
        self.assertEqual(set(saved), {1, 2, 4})
        self.assertEqual(saved[1].pk, original[1])
        self.assertEqual((saved[2].pk, saved[2].name), (original[2], "new"))
        self.assertEqual(saved[4].name, "D")

    def test_snmp_missing_sensor_is_not_recovery_or_current_measurement(self):
        self.snmp.record_poll_result(self.pk, SnmpSnapshot(
            cpu_percent=100, temperature_c=90, temperature_detail="Board: 90°C"))
        self.snmp.record_poll_result(self.pk, SnmpSnapshot(uptime_cs=30000))
        row = DeviceSnmp.objects.get(device=self.device)
        self.assertEqual((row.cpu_percent, row.temperature_c, row.temperature_detail), (None, None, ""))
        self.assertTrue(row.cpu_alert_open and row.temp_alert_open)
        summary = self.snmp.fleet_overview()
        self.assertEqual((summary["max_cpu_percent"], summary["max_temp_c"]), (None, None))
        self.assertIn("reading unavailable", self.snmp.health_notice()["detail"])
        recovered = self.snmp.record_poll_result(self.pk, SnmpSnapshot(cpu_percent=0, temperature_c=32))
        self.assertEqual(recovered.cpu_percent, 0)
        self.assertFalse(recovered.cpu_alert_open or recovered.temp_alert_open)

    def test_snmp_paged_snapshot_api_keeps_legacy_and_never_repolls(self):
        from domain.snmp.mib import attach_interface_hierarchy
        DeviceSnmp.objects.create(device=self.device,enabled=True)
        self.snmp.create_profile({"name":"Paged fixture RO","community":"synthetic-only","is_default":True})
        self.addCleanup(self.snmp._invalidate_live_profiles)
        names={"1":"Eth-Trunk100",**{str(i):f"GE0/0/{i}" for i in range(2,23)}}
        ports=parse_interfaces({"name":names,"type":{str(i):161 if i==1 else 6 for i in range(1,23)},
                                "oper":{str(i):1 for i in range(1,23)},"admin":{str(i):1 for i in range(1,23)}})
        ports=attach_interface_hierarchy(ports,{f"1.{i}":1 for i in range(2,23)})
        url=f"/api/snmp/devices/{self.pk}/live"
        from domain.snmp.entities import NeighborRow
        neighbors = [NeighborRow("LLDP", "GE0/0/2", f"switch-{i}", "Eth1", "", "") for i in range(26)]
        with patch.object(self.snmp.client,"poll_live",return_value=(ports,neighbors)) as poll:
            self.assertEqual(self.client.get(url,{"paged":1},secure=True).status_code,401)
            self.client.force_login(self.viewer)
            first=self.client.get(url,{"paged":1,"size":10},secure=True)
            self.assertEqual(first.status_code,200,first.content)
            self.assertIn("no-store",{part.strip() for part in first["Cache-Control"].split(",")})
            payload=first.json()
            self.assertEqual((payload["total"],payload["page"],payload["pages"]),(22,1,3))
            self.assertEqual(len(payload["interfaces"]),10)
            token=payload["snapshot"]
            self.assertIsNone(payload["interfaces"][0]["in_errors"])
            self.assertEqual((payload["neighbor_total"], len(payload["neighbors"])), (26, 25))
            more = self.client.get(url, {"paged":1, "snapshot":token, "neighbor_page":2}, secure=True).json()
            self.assertEqual([n["remote_device"] for n in more["neighbors"]], ["switch-25"])
            self.assertEqual(self.client.get(url, {"paged":1, "neighbor_page":"x"}, secure=True).status_code, 400)
            second=self.client.get(url,{"paged":1,"snapshot":token,"page":2,"size":10},secure=True).json()
            self.assertEqual(len(second["interfaces"]),11)
            self.assertTrue(second["interfaces"][0]["context"])
            self.assertEqual(second["interfaces"][0]["name"],"Eth-Trunk100")
            third=self.client.get(url,{"paged":1,"snapshot":token,"page":3,"size":10},secure=True).json()
            self.assertEqual(len(third["interfaces"]),3)
            ids=[p["index"] for page in (payload,second,third) for p in page["interfaces"] if not p["context"]]
            self.assertEqual(ids,list(range(1,23)))
            search=self.client.get(url,{"paged":1,"snapshot":token,"q":"GE0/0/22"},secure=True).json()
            self.assertEqual(search["total"],1)
            self.assertEqual([r["name"] for r in search["interfaces"]],["Eth-Trunk100","GE0/0/22"])
            legacy=self.client.get(url,secure=True).json()
            self.assertEqual(len(legacy["interfaces"]),22)
            self.assertEqual(len(legacy["neighbors"]), 26)
            self.assertNotIn("snapshot",legacy)
            self.assertEqual(poll.call_count,1)
            self.client.force_login(self.operator)
            self.assertEqual(self.client.get(url,{"paged":1,"snapshot":token},secure=True).status_code,409)
            self.client.force_login(self.viewer)
            self.assertEqual(self.client.get(url,{"paged":1,"snapshot":"invalid"},secure=True).status_code,409)
            self.assertEqual(self.client.get(url,{"snapshot":"invalid"},secure=True).status_code,400)
            self.assertEqual(self.client.get(url,{"paged":1,"snapshot":token,"fresh":1},secure=True).status_code,400)
            DeviceSnmp.objects.filter(device=self.device).update(enabled=False)
            self.assertEqual(self.client.get(url,{"paged":1,"snapshot":token},secure=True).status_code,409)
            self.assertEqual(poll.call_count,1)

    def test_live_rx_is_timestamped_and_not_reassigned_to_another_interface(self):
        from dataclasses import replace
        ports = parse_interfaces({"name": {"1": b"Gi0/0"}})
        self.poll("ABC123", tuple(ports))
        at = timezone.now()
        scope = self.snmp.repo.live_scope(self.pk, self.device.ip)[0]
        self.snmp.repo.save_live_ports(self.pk, self.device.ip, [replace(ports[0], rx_power_dbm=-18.5)], at,
                                       expected_scope=scope)
        self.poll("ABC123", tuple(ports))
        reading = PortReading.objects.get()
        self.assertEqual((reading.rx, reading.rx_at), (-18.5, at))
        self.poll("ABC123", (replace(ports[0], name="Gi0/2"),))
        self.assertIsNone(PortReading.objects.get().rx)

    def test_encrypted_new_snapshots_and_legacy_reads_exports_and_authentication(self):
        import zipfile
        from cryptography.fernet import Fernet
        from infrastructure.backups import envelope, selectors
        from core.exceptions import ApiError

        key_path = Path(storage.root()) / "secret.key"
        with self.settings(FERNET_KEY_FILE=key_path):
            config = "hostname edge\nusername demo password TEST-ONLY-SECRET\nend\n"
            staged = storage.stage_backup("edge", config)
            self.assertTrue(staged.tmp.read_bytes().startswith(envelope.MAGIC))
            self.assertNotIn(b"TEST-ONLY-SECRET", staged.tmp.read_bytes())
            storage.publish_staged(staged)
            storage.finalize_backup(staged)
            self.assertTrue(staged.final.read_bytes().startswith(envelope.MAGIC))
            self.assertEqual(storage.read_text(staged.final), config)
            self.assertEqual(container.backups().verify("edge", staged.rel)["status"], "verified")
            self.assertEqual(container.backups().download("edge", staged.rel, False),
                             ("bytes", staged.final.name, config.encode()))
            legacy = staged.final.with_name("edge_20000101_000000.txt")
            legacy.write_bytes(b"hostname previous\nend\n")
            legacy_rel = legacy.relative_to(storage.device_folder("edge")).as_posix()
            self.assertEqual(storage.read_text(legacy), "hostname previous\nend\n")
            self.assertIn("+hostname edge", selectors.version_diff("edge", legacy_rel, staged.rel))
            buf, count = storage.zip_of([storage.device_folder("edge")], every_version=True)
            self.addCleanup(buf.close)
            self.assertEqual(count, 2)
            with zipfile.ZipFile(buf) as archive:
                self.assertIn(config.encode(), [archive.read(name) for name in archive.namelist()])
                self.assertIn(b"hostname previous\nend\n", [archive.read(name) for name in archive.namelist()])
            missing = key_path.with_name("missing.key")
            with self.settings(FERNET_KEY_FILE=missing):
                with self.assertRaises(ApiError):
                    storage.read_snapshot_bytes(staged.final)
                self.assertFalse(missing.exists())
            # Existing ciphertext remains readable after the normal key rotation.
            key_path.with_name("secret.key.old").write_bytes(key_path.read_bytes())
            key_path.write_bytes(Fernet.generate_key())
            self.assertEqual(storage.read_text(staged.final), config)
            raw = bytearray(staged.final.read_bytes())
            i = len(envelope.MAGIC) + 20
            raw[i] = ord("A") if raw[i] != ord("A") else ord("B")
            staged.final.write_bytes(raw)
            with self.assertRaises(ApiError):
                storage.read_text(staged.final)
            self.assertEqual(container.backups().verify("edge", staged.rel)["status"], "invalid")

    def test_snapshot_verification_distinguishes_unverified_and_corrupt_files(self):
        staged = storage.stage_backup("edge", "hostname edge\nend\n")
        storage.publish_staged(staged)
        def status():
            return container.backups().verify("edge", staged.rel)["status"]

        self.assertEqual(status(), "unverified")
        storage.finalize_backup(staged)
        self.assertEqual(status(), "verified")
        staged.final.write_bytes(b"hostname changed")
        self.assertEqual(status(), "mismatch")
        staged.final.write_bytes(b"hostname changed\n--More--")
        self.assertEqual(status(), "incomplete")
        staged.final.write_bytes(b"  \n")
        self.assertEqual(status(), "empty")
