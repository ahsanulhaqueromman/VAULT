"""The derived index serves stable complete-session pages with no global 20k cutoff."""

import os
import time
from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from infrastructure.accounts.models import User
from infrastructure.commandlog import report_index
from infrastructure.commandlog.models import (
    CommandEvent,
    SessionReport,
    SessionReportRow,
)
from presentation.commandlog.views import session_log


class SessionReportIndexTests(TestCase):
    def test_action_account_and_router_filters_match_csv_and_ignore_similar_names(self):
        import csv
        import io

        now = timezone.now()
        owner = User.objects.create_user(username="report-admin", role="admin")
        self.client.force_login(owner)
        report = report_index.begin(owner.pk, report_index.scope_key({"hours": 24}), {})
        rows = []
        for i, (account, ip) in enumerate(
            [("Alice", "192.0.2.1"), ("Alice", "192.0.2.10"), ("alice2", "192.0.2.1"), ("ALICE", "192.0.2.1")]
        ):
            event = {"kind": "command", "command": f"show interface {i}", "ts": now, "ambiguous_source": i == 3}
            rows.append(
                {
                    "key": str(i),
                    "username": account,
                    "device_ip": ip,
                    "start": now,
                    "last": now,
                    "status": "active",
                    "commands": 1,
                    "changes": 0,
                    "risky": 0,
                    "events": [event],
                }
            )
        report_index.append(report, rows)
        report_index.finish(report, {"complete": True})
        base = "/api/radius/commands/report"
        query = f"?hours=24&report={report.pk}&group=action&user=alice&device=192.0.2.1"
        result = self.client.get(base + query, secure=True).json()
        self.assertEqual((result["total"], result["totals"]["devices"], result["totals"]["users"]), (2, 1, 1))
        commands = [e["command"] for e in result["actions"]]
        self.assertEqual(commands, ["show interface 3", "show interface 0"])
        filtered = self.client.get(base + query + "&filter=ambiguous", secure=True).json()
        self.assertEqual([e["command"] for e in filtered["actions"]], ["show interface 3"])
        by_session = query.replace("group=action", "group=command_sessions")
        result = self.client.get(base + by_session, secure=True).json()
        self.assertEqual(result["total"], 2)
        self.assertEqual([s["key"] for s in result["sessions"]], ["3", "0"])
        self.assertNotIn("actions", result)
        scoped = self.client.get(base + by_session + "&filter=ambiguous", secure=True).json()
        self.assertEqual([s["key"] for s in scoped["sessions"]], ["3"])
        row = scoped["sessions"][0]["report_row_id"]
        detail = self.client.get(base + by_session + f"&filter=ambiguous&row={row}", secure=True).json()
        self.assertTrue(detail["session"]["events"][0]["matched"])
        response = self.client.get(base + "/export" + query, secure=True)
        data = list(csv.DictReader(io.StringIO(b"".join(response.streaming_content).decode("utf-8-sig"))))
        self.assertEqual([r["Command"] for r in data], commands)
        self.assertEqual(data[0]["Source basis"], "Multiple possible sources")
        response = self.client.get(base + "/export" + by_session, secure=True)
        self.assertEqual(list(csv.DictReader(io.StringIO(b"".join(response.streaming_content).decode("utf-8-sig")))), data)

    def test_config_mode_is_marked_in_preview_detail_and_history_without_counting_a_change(self):
        now = timezone.now()
        owner = User.objects.create_user(username="mode-admin", role="admin")
        self.client.force_login(owner)
        report = report_index.begin(owner.pk, report_index.scope_key({"hours": 24}), {})
        events = [{"kind": "command", "vendor": vendor, "command": cmd, "ts": now}
                  for vendor, cmd in (("huawei", "display version"), ("huawei", "system-view"),
                                      ("cisco", "conf t"), ("juniper", "edit"))]
        report_index.append(report, [{"key": "visit", "username": "Alice", "device_ip": "192.0.2.1",
                                      "start": now, "last": now, "status": "active", "commands": len(events),
                                      "changes": 0, "risky": 0, "events": events}])
        report_index.finish(report, {"complete": True})
        base = f"/api/radius/commands/report?hours=24&report={report.pk}"
        row, = self.client.get(base, secure=True).json()["sessions"]
        self.assertTrue(row["latest"]["config_mode"])
        self.assertEqual(row["changes"], 0)
        detail = self.client.get(base + f"&row={row['report_row_id']}", secure=True).json()["session"]
        actions = self.client.get(base + "&group=action", secure=True).json()["actions"]
        for items in (detail["events"], actions):
            self.assertEqual({e["command"] for e in items if e.get("config_mode")}, {"system-view", "conf t", "edit"})
            self.assertTrue(all(e["kind"] == "command" for e in items))

    def test_cli_modes_have_distinct_filter_and_full_history_export(self):
        import csv
        import io
        from domain.commandlog.sessions import assemble

        now = timezone.now()
        owner = User.objects.create_user(username="navigation-admin", role="admin")
        self.client.force_login(owner)
        report = report_index.begin(owner.pk, report_index.scope_key({"hours": 24}), {})
        events = [{"id": i, "kind": kind, "vendor": "huawei", "command": command,
                   "ts": now+timedelta(seconds=i), "username": "Alice", "device_ip": "192.0.2.1",
                   "source_ip": "192.0.2.2", "result": ""}
                  for i, (kind, command) in enumerate((("login", ""), ("command", "display version"),
                    ("change", "system-view"), ("change", "quit"), ("command", "quit"), ("logout", "")))]
        rows, totals = assemble(events, now, now+timedelta(minutes=1), with_events=True)
        report_index.append(report, rows)
        report_index.finish(report, {"complete": True})
        base = f"/api/radius/commands/report?hours=24&report={report.pk}"
        row, = self.client.get(base, secure=True).json()["sessions"]
        self.assertEqual(row["latest"]["mode_action"], "mode-exit")
        self.assertEqual(row["changes"], 0)
        self.assertEqual(row["commands"], 4)
        self.assertEqual(row["mode_commands"], 3)
        self.assertEqual(row["status"], "closed")
        self.assertIsNone(row["saved"])
        self.assertEqual(totals["changes"], 0)
        for kind, expected in (("view", ["display version"]), ("mode", ["quit", "quit", "system-view"]), ("changes", [])):
            with self.subTest(kind=kind):
                actions = self.client.get(base + "&group=action&filter=" + kind, secure=True).json()["actions"]
                self.assertEqual([e["command"] for e in actions], expected)
        rowid = row["report_row_id"]
        detail = self.client.get(base + f"&group=command_sessions&filter=mode&row={rowid}", secure=True).json()["session"]
        self.assertEqual([e["matched"] for e in detail["events"]], [False, True, True, True])
        self.assertEqual([e.get("mode_action") for e in detail["events"]], [None, "config-entry", "mode-exit", "mode-exit"])
        response = self.client.get(f"/api/radius/commands/report/export?hours=24&report={report.pk}&group=action&filter=mode", secure=True)
        exported = list(csv.DictReader(io.StringIO(b"".join(response.streaming_content).decode("utf-8-sig"))))
        self.assertEqual([e["Command"] for e in exported], ["quit", "quit", "system-view"])

    def test_failed_save_attempt_remains_visible_in_both_filters(self):
        now = timezone.now()
        report = report_index.begin(1, "failed-save", {})
        event = {"kind": "change", "command": "save", "vendor": "huawei", "result": "Failed", "ts": now}
        report_index.append(
            report,
            [
                {
                    "key": "a",
                    "username": "Alice",
                    "device_ip": "192.0.2.1",
                    "start": now,
                    "last": now,
                    "status": "active",
                    "commands": 0,
                    "changes": 1,
                    "risky": 0,
                    "events": [event],
                    "saved": False,
                }
            ],
        )
        report_index.finish(report, {"complete": True})
        report.refresh_from_db()
        for result in ("saves", "failed"):
            actions = report_index.page(report, group="action", result=result)["actions"]
            self.assertEqual(len(actions), 1)
            self.assertTrue(actions[0]["failed"])
        session = report_index.page(report)["sessions"][0]
        self.assertTrue(session["latest"]["failed"])
        self.assertFalse(session["saved"])

    def test_action_pages_keep_repeated_commands_and_link_to_their_exact_position(self):
        now = timezone.now()
        since = now - timedelta(minutes=30)
        report = report_index.begin(1, "actions", {"since": since.isoformat(), "until": now.isoformat()})
        events = [{"kind": "command", "command": "display version", "ts": since - timedelta(seconds=1)}]
        events.extend([{"kind": "command", "command": "display version", "ts": since}] * 100)
        events.extend(
            [
                {
                    "kind": "change",
                    "command": "undo description",
                    "ts": since,
                    "risky": True,
                    "result": "Denied",
                    "source_ip": "192.0.2.99",
                },
                {"kind": "change", "command": "save", "ts": since, "save": "save"},
            ]
        )
        row = {
            "key": "a",
            "username": "Alice",
            "device_ip": "192.0.2.1",
            "device": "Core",
            "start": events[0]["ts"],
            "last": since,
            "status": "no-logout",
            "login_seen": False,
            "source_ip": "192.0.2.50",
            "commands": 101,
            "changes": 1,
            "risky": 1,
            "events": events,
        }
        report_index.append(
            report,
            [
                row,
                {
                    **row,
                    "key": "b",
                    "commands": 0,
                    "changes": 0,
                    "risky": 0,
                    "events": [],
                    "login_seen": True,
                    "status": "closed",
                },
            ],
        )
        report_index.finish(report, {"complete": True})
        report.refresh_from_db()
        with self.assertNumQueries(1):
            first = report_index.page(report, group="action", size=100)
        last = report_index.page(report, group="action", number=2, size=100)
        self.assertEqual(first["totals"]["failures"], 1)
        for group in ("user", "device"):
            card = report_index.page(report, group=group)["groups"][0]
            self.assertEqual((card["failures"], card["silent"]), (1, 1))
        self.assertEqual(first["total"], 102)
        self.assertEqual([e["position"] for e in first["actions"] + last["actions"]], list(range(102, 0, -1)))
        saved, denied = first["actions"][:2]
        self.assertEqual((saved["source_ip"], saved["session_source"]), ("192.0.2.50", True))
        self.assertEqual((denied["source_ip"], denied["session_source"]), ("192.0.2.99", False))
        for result in ("failed", "changes", "risky"):
            self.assertEqual(report_index.page(report, group="action", result=result)["actions"], [denied])
        self.assertEqual(report_index.page(report, group="action", result="saves")["actions"], [saved])
        self.assertEqual(report_index.page(report, group="action", result="view")["total"], 100)
        self.assertEqual(list(report_index.export_actions(report, "", "denied")), [denied])
        self.assertEqual(report_index.page(report, group="action", q="core")["total"], 102)
        self.assertEqual(report_index.detail(report, denied["report_row_id"], locate="denied")["event_page"], 2)
        with self.assertNumQueries(1):
            cards = report_index.page(report, group="command_sessions")
        self.assertEqual((cards["total"], cards["totals"]["events"]), (1, 102))
        self.assertEqual([s["key"] for s in cards["sessions"]], ["a"])
        self.assertNotIn("events", cards["sessions"][0])
        detail = report_index.detail(report, denied["report_row_id"], command_filter="failed", locate_match=True)
        self.assertEqual((detail["event_page"], detail["event_total"]), (2, 103))
        self.assertEqual([e["matched"] for e in detail["events"]], [False, True, False])
        earlier = report_index.detail(report, denied["report_row_id"], command_filter="view")
        self.assertEqual([e["matched"] for e in earlier["events"]], [False] + [True] * 99)
        for result in ("failed", "missing", "changes", "risky"):
            data = report_index.page(report, result=result)
            self.assertEqual(data["total"], 1)
            self.assertEqual(data["sessions"][0]["key"], "a")
            self.assertEqual(data["sessions"][0]["latest"]["command"], "save")
        self.assertEqual(report_index.page(report, result="silent")["sessions"][0]["key"], "b")

    def test_stable_query_pages_across_twenty_thousand_complete_sessions(self):
        now = timezone.now()
        report = report_index.begin(1, "scope", {"hours": 24})
        for start in range(0, 20017, 250):
            rows = []
            for i in range(start, min(start + 250, 20017)):
                at = now - timedelta(seconds=i)
                rows.append(
                    {
                        "key": str(i),
                        "username": "Alice" if i % 2 == 0 else "Bob",
                        "device_ip": "192.0.2.10",
                        "start": at,
                        "last": at,
                        "status": "active" if i == 20016 else "closed",
                        "changes": 1 if i % 2 else 0,
                        "commands": 1,
                        "risky": 0,
                        "event_count": 1,
                        "events": [{"kind": "command", "ts": at, "command": "show status"}],
                    }
                )
            report_index.append(report, rows)
        with self.assertRaisesRegex(ValueError, "not ready"):
            report_index.page(report)
        report_index.finish(report, {"complete": True})
        report.refresh_from_db()
        self.assertIsNone(report_index.get(2, report.pk, "scope"))
        self.assertIsNone(report_index.get(1, report.pk, "wrong-scope"))
        first = report_index.page(report, 1, 100)
        last = report_index.page(report, 9999, 100)
        self.assertEqual(first["totals"]["sessions"], 20017)
        self.assertEqual(first["pages"], 201)
        self.assertEqual(first["sessions"][0]["key"], "20016")  # active first
        self.assertEqual(len(first["sessions"]), 100)
        self.assertEqual(last["page"], 201)
        self.assertEqual(len(last["sessions"]), 17)
        with self.assertNumQueries(1):
            matches = report_index.page(report, 201, 100, group="command_sessions")
        self.assertEqual(matches["sessions"], last["sessions"])
        self.assertNotIn("events", first["sessions"][0])  # details are separately stored
        self.assertEqual(
            SessionReportRow.objects.filter(report=report, key="0").get().event_rows.get().payload["command"],
            "show status",
        )
        changed = report_index.page(report, 1, 25, result="changes", user="BOB")
        self.assertEqual(changed["totals"]["sessions"], 10008)
        self.assertEqual(len(changed["sessions"]), 25)
        self.assertTrue(all(row["username"] == "Bob" for row in changed["sessions"]))
        self.assertTrue(first["coverage"]["complete"])

    def test_receiver_loss_is_scoped_to_report_even_after_dismissal(self):
        from types import SimpleNamespace
        from infrastructure.commandlog import services

        now = timezone.now()
        services.heartbeat(514, dropped=7, now=now - timedelta(minutes=5))
        services.heartbeat(514, dropped=3, now=now - timedelta(days=2))
        services.dismiss_note("dropped")
        for hours, expected in [(24, 7), (0, 0)]:
            report = report_index.begin(1, f"loss-{hours}", {})
            report_index.build(report, SimpleNamespace(report_batches=lambda **kwargs: []),
                               since=now - timedelta(hours=hours), until=now, now=now)
            report.refresh_from_db()
            self.assertEqual(report.coverage["dropped"], expected)
            self.assertEqual(report.coverage["complete"], not expected)

    def test_expiring_derived_index_does_not_delete_audit_data(self):
        now = timezone.now()
        event = CommandEvent.objects.create(kind="login-failed", username="attacker", device_ip="192.0.2.10")
        report = report_index.begin(1, "scope", {})
        report.expires_at = now - timedelta(seconds=1)
        report.state = "ready"
        report.save(update_fields=["expires_at", "state"])
        report_index.prune_expired(now)
        self.assertIsNone(report_index.get(1, report.pk, "scope"))
        self.assertFalse(SessionReport.objects.filter(pk=report.pk).exists())
        self.assertTrue(CommandEvent.objects.filter(pk=event.pk).exists())

    def test_build_reconstructs_more_than_20000_real_events_without_raw_cutoff(self):
        now = timezone.now()
        start = now - timedelta(hours=2)
        CommandEvent.objects.bulk_create(
            [CommandEvent(kind="login", username="Alice", device_ip="192.0.2.10", received_at=start)]
            + [
                CommandEvent(
                    kind="command",
                    username="alice",
                    device_ip="192.0.2.10",
                    received_at=start + timedelta(seconds=1 + i % 120),
                    command="show status",
                )
                for i in range(20017)
            ]
            + [
                CommandEvent(
                    kind="logout", username="Alice", device_ip="192.0.2.10", received_at=start + timedelta(minutes=3)
                )
            ],
            batch_size=1000,
        )
        report = report_index.begin(1, "full", {"hours": 24})
        with (
            patch.object(session_log.radius, "nas_addresses", return_value=[]),
            patch.object(session_log.radius, "report_usernames", return_value=(set(), [])),
            patch.object(session_log.radius, "accounting_stop_devices", return_value=[]),
            patch.object(session_log.radius, "accepted_logins", return_value=[]),
            patch.object(session_log.radius, "accounting_stops", return_value=[]),
            patch.object(session_log.radius, "namer", return_value=lambda ip: "Lab router"),
        ):
            report_index.build(report, session_log, since=now - timedelta(days=1), until=now, now=now)
        report.refresh_from_db()
        data = report_index.page(report)
        self.assertTrue(data["coverage"]["complete"])
        self.assertEqual(data["totals"]["sessions"], 1)
        self.assertEqual(data["totals"]["commands"], 20017)
        with self.assertNumQueries(1):
            oldest = report_index.page(report, group="action", number=201, size=100)
        self.assertEqual((oldest["total"], len(oldest["actions"])), (20017, 17))
        cards = report_index.page(report, group="command_sessions", result="view")
        self.assertEqual((cards["total"], cards["totals"]["events"]), (1, 20017))
        with self.assertNumQueries(2):
            end = report_index.detail(report, cards["sessions"][0]["report_row_id"], 201, command_filter="view")
        self.assertEqual(len(end["events"]), 17)
        self.assertTrue(all(e["matched"] for e in end["events"]))
        self.assertEqual(data["sessions"][0]["status"], "closed")
        self.assertEqual(report.rows.get().event_rows.order_by("position").last().payload["command"], "show status")
        last = report_index.detail(report, report.rows.get().pk, 9999, 100)
        self.assertEqual(last["event_total"], 20017)
        self.assertEqual(len(last["events"]), 17)

    def test_admin_report_api_queues_and_pages_same_generation(self):
        now = timezone.now()
        CommandEvent.objects.bulk_create(
            [
                CommandEvent(
                    kind="login",
                    username=f"user-{i}",
                    device_ip="192.0.2.10",
                    received_at=now - timedelta(minutes=i + 1),
                )
                for i in range(25)
            ]
        )
        self.client.force_login(User.objects.create_user(username="report-admin", role="admin"))
        base = "/api/radius/commands/report?hours=24&page=1&size=10"
        pending = self.client.get(base, secure=True)
        self.assertEqual(pending.status_code, 202)
        identifier = pending.json()["report"]
        self.assertEqual(self.client.get(base, secure=True).json()["report"], identifier)
        with (
            patch.object(session_log.radius, "nas_addresses", return_value=[]),
            patch.object(session_log.radius, "report_usernames", return_value=(set(), [])),
            patch.object(session_log.radius, "accounting_stop_devices", return_value=[]),
            patch.object(session_log.radius, "accepted_logins", return_value=[]),
            patch.object(session_log.radius, "accounting_stops", return_value=[]),
            patch.object(session_log.radius, "accounting_open", return_value=[]),
            patch.object(session_log.radius, "namer", return_value=lambda ip: "Lab router"),
        ):
            self.assertTrue(report_index.run_next(session_log))
        first = self.client.get(base + f"&report={identifier}", secure=True).json()
        second = self.client.get(
            f"/api/radius/commands/report?hours=24&page=2&size=10&report={identifier}", secure=True
        ).json()
        self.assertEqual(first["state"], "ready")
        self.assertEqual(first["totals"]["sessions"], 25)
        self.assertEqual(second["page"], 2)
        groups = self.client.get(base + f"&report={identifier}&group=user", secure=True).json()
        self.assertEqual(groups["total"], 25)
        self.assertEqual(len(groups["groups"]), 10)
        focus = self.client.get(base + f"&report={identifier}&group=user&focus=USER-24", secure=True).json()
        self.assertTrue(any(g["key"] == "user-24" for g in focus["groups"]))
        export = self.client.get(f"/api/radius/commands/report/export?hours=24&report={identifier}", secure=True)
        self.assertEqual(export.status_code, 200)
        import csv
        import io

        exported = list(csv.DictReader(io.StringIO(b"".join(export.streaming_content).decode("utf-8-sig"))))
        self.assertEqual(len(exported), 25)
        self.assertEqual({r["User"] for r in exported}, {f"user-{i}" for i in range(25)})
        self.assertFalse({s["key"] for s in first["sessions"]} & {s["key"] for s in second["sessions"]})
        row_id = second["sessions"][0]["report_row_id"]
        detail = self.client.get(base + f"&report={identifier}&row={row_id}", secure=True).json()
        self.assertEqual(detail["session"]["key"], second["sessions"][0]["key"])
        self.client.force_login(User.objects.create_user(username="other-admin", role="admin"))
        self.assertEqual(self.client.get(base + f"&report={identifier}", secure=True).status_code, 404)
        self.client.force_login(User.objects.create_user(username="report-viewer", role="viewer"))
        self.assertEqual(self.client.get(base, secure=True).status_code, 403)

    def test_report_across_one_thousand_devices_under_failed_login_flood(self):
        now = timezone.now()
        rows = []
        device_count = int(os.environ.get("VAULT_SESSION_SCALE_DEVICES", "1000"))
        for i in range(device_count):
            ip = f"10.20.{i // 256}.{i % 256}"
            user = f"operator-{i % 20}"
            rows.extend(
                [
                    CommandEvent(kind="login", username=user, device_ip=ip, received_at=now - timedelta(minutes=30)),
                    CommandEvent(
                        kind="command",
                        username=user,
                        device_ip=ip,
                        received_at=now - timedelta(minutes=29),
                        command="show status",
                    ),
                    CommandEvent(kind="logout", username=user, device_ip=ip, received_at=now - timedelta(minutes=28)),
                ]
            )
        rows.extend(
            CommandEvent(
                kind="login-failed",
                username=f"reject-{i % 974}",
                device_ip=f"10.20.{(i % device_count) // 256}.{(i % device_count) % 256}",
                received_at=now - timedelta(minutes=29),
            )
            for i in range(50178)
        )
        CommandEvent.objects.bulk_create(rows, batch_size=1000)
        report = report_index.begin(1, "scale", {"hours": 24})
        started = time.monotonic()
        with (
            patch.object(session_log.radius, "nas_addresses", return_value=[]),
            patch.object(session_log.radius, "report_usernames", return_value=(set(), [])),
            patch.object(session_log.radius, "accounting_stop_devices", return_value=[]),
            patch.object(session_log.radius, "accepted_logins", return_value=[]),
            patch.object(session_log.radius, "accounting_stops", return_value=[]),
            patch.object(session_log.radius, "namer", return_value=lambda ip: ip),
        ):
            report_index.build(report, session_log, since=now - timedelta(days=1), until=now, now=now)
        report.refresh_from_db()
        build_seconds = time.monotonic() - started
        start_page = time.monotonic()
        first = report_index.page(report, 1, 100)
        last = report_index.page(report, device_count // 100, 100)
        print(
            f"SCALE devices={device_count} build_seconds={build_seconds:.3f} two_pages_seconds={time.monotonic() - start_page:.3f}"
        )
        self.assertTrue(first["coverage"]["complete"])
        self.assertEqual(first["totals"]["sessions"], device_count)
        self.assertEqual(first["totals"]["devices"], device_count)
        self.assertEqual(first["totals"]["commands"], device_count)
        self.assertEqual(last["page"], device_count // 100)
        self.assertEqual(len(last["sessions"]), 100)
        self.assertFalse(
            {x["report_row_id"] for x in first["sessions"]} & {x["report_row_id"] for x in last["sessions"]}
        )
        self.assertEqual(CommandEvent.objects.filter(kind="login-failed").count(), 50178)

    def test_orphaned_builder_recovers_without_deleting_source_data(self):
        report = report_index.begin(1, "orphan", {})
        self.assertFalse(report_index.run_next(session_log))
        report.refresh_from_db()
        self.assertEqual(report.state, "failed")

    def test_grouped_query_cost_search_and_nested_pages(self):
        now = timezone.now()
        report = report_index.begin(1, "groups", {})
        rows = []
        for i in range(60):
            at = now - timedelta(minutes=i + 1)
            # The first user spans multiple pages and multiple devices.
            user = ("Alice" if i % 2 else "ALICE") if i < 25 else f"user-{i}"
            events = [{"kind": "command", "ts": at, "command": "show interfaces"}]
            if i == 0:
                events = events * 100 + [{"kind": "change", "ts": at, "command": "description Campus"}]
            rows.append(
                {
                    "key": str(i),
                    "username": user,
                    "device_ip": f"192.0.2.{i % 20 + 1}",
                    "device": f"Core-{i % 20}",
                    "source_ip": "198.51.100.123",
                    "start": at,
                    "last": at,
                    "status": "active" if i == 0 else "closed",
                    "changes": int(i == 0),
                    "commands": len(events) - int(i == 0),
                    "risky": 0,
                    "events": events,
                }
            )
        report_index.append(report, rows)
        report_index.finish(report, {"complete": True})
        report.refresh_from_db()
        with self.assertNumQueries(1):
            users = report_index.page(report, group="user", size=10)
        with self.assertNumQueries(1):
            devices = report_index.page(report, group="device", size=100)
        self.assertEqual((users["total"], users["pages"]), (36, 4))
        self.assertEqual(users["groups"][0]["sessions"], 25)
        self.assertEqual(users["groups"][0]["peer_count"], 20)
        self.assertEqual(devices["groups"][0]["peer_count"], 2)
        self.assertEqual(devices["total"], 20)
        self.assertEqual(report_index.page(report, user="aLice", number=3)["sessions"][0]["key"], "20")
        self.assertEqual(report_index.page(report, device="192.0.2.1")["total"], 3)
        self.assertEqual(report_index.page(report, q="198.51.100.123")["total"], 60)
        self.assertEqual(report_index.page(report, q="CORE-17")["total"], 3)
        self.assertEqual(report_index.page(report, user="alice", changes_only=True)["total"], 1)
        match = report_index.page(report, q="campus", result="active")
        self.assertEqual(match["total"], 1)
        pk = match["sessions"][0]["report_row_id"]
        self.assertEqual(report_index.detail(report, pk, 2)["events"][0]["kind"], "change")
        self.assertEqual(report_index.detail(report, pk, locate="CAMPUS")["event_page"], 2)
        changes = report_index.detail(report, pk, changes_only=True, locate="campus")
        self.assertEqual((changes["event_total"], changes["event_pages"]), (1, 1))
        self.assertEqual(changes["events"][0]["command"], "description Campus")
        self.assertEqual(len(report_index.page(report, q="campus", printing=True)["sessions"][0]["events"]), 101)
        with self.assertNumQueries(1):
            exported = [(row["key"], len(list(events))) for row, events in report_index.export_rows(report, q="campus")]
        self.assertEqual(exported, [("0", 101)])

    def test_report_discovers_long_running_sessions_from_open_accounting(self):
        from django.db import connection
        from infrastructure.radius import selectors

        now = timezone.now()
        ip = "192.0.2.8"
        with connection.cursor() as cur:
            cur.execute("""CREATE TEMP TABLE radpostauth (
                username text, reply text, authdate timestamp, nasipaddress text, callingstationid text
            ) ON COMMIT DROP""")
            cur.execute("""CREATE TEMP TABLE radacct (
                username text, nasipaddress inet, acctstarttime timestamp, acctstoptime timestamp,
                acctupdatetime timestamp, callingstationid text, acctsessiontime integer, acctinterval integer
            ) ON COMMIT DROP""")
            cur.execute("""INSERT INTO radpostauth SELECT 'User-' || n, 'Access-Accept',
                (now() AT TIME ZONE 'UTC') - n * interval '1 hour', '192.0.2.8', '192.0.2.100'
                FROM unnest(ARRAY[25,72]) n""")
            cur.execute("""INSERT INTO radacct SELECT username, '192.0.2.8'::inet, authdate, NULL,
                (now() AT TIME ZONE 'UTC') - interval '1 minute', callingstationid, NULL, 120 FROM radpostauth""")
        with (
            patch.object(selectors, "DB", "default"),
            patch.object(selectors, "_login_columns", return_value={"nasipaddress", "callingstationid"}),
            patch.object(selectors, "_LOGIN_COLS", {"offset": 0, "acct": {"acctinterval"}}),
            patch.object(session_log.radius, "nas_addresses", return_value=[(ip, "cisco")]),
            patch.object(session_log.radius, "namer", return_value=lambda ip: "Core"),
        ):
            for include_open in (True, False):
                batches = list(session_log.report_batches(since=now - timedelta(hours=24), until=now,
                                                          now=now, include_open=include_open))
                self.assertFalse(any(batch["unavailable"] for batch in batches))
                sessions = {(s["username"], s["status"]) for batch in batches for s in batch["sessions"]}
                self.assertEqual(sessions, {("User-25", "active"), ("User-72", "active")} if include_open else set())

    def test_radius_only_users_and_batched_syslog_merge(self):
        from django.db import connection

        from infrastructure.radius import selectors

        now = timezone.now()
        ip = "192.0.2.8"
        with connection.cursor() as cur:
            cur.execute("""CREATE TEMP TABLE radpostauth (
                username text, reply text, authdate timestamp, nasipaddress text, callingstationid text
            ) ON COMMIT DROP""")
            cur.execute("""CREATE TEMP TABLE radacct (
                username text, nasipaddress inet, acctstarttime timestamp, acctstoptime timestamp,
                acctupdatetime timestamp, callingstationid text, acctsessiontime integer
            ) ON COMMIT DROP""")
            cur.execute("""INSERT INTO radpostauth SELECT 'User-' || n, 'Access-Accept',
                (now() AT TIME ZONE 'UTC') - interval '1 hour', '192.0.2.8', '192.0.2.100'
                FROM generate_series(1, 105) n""")
            cur.execute("""INSERT INTO radacct SELECT lower(username), '192.0.2.8'::inet, authdate,
                authdate + interval '10 minutes', NULL, callingstationid, 600 FROM radpostauth""")
        CommandEvent.objects.create(
            username="USER-3",
            device_ip=ip,
            received_at=now - timedelta(minutes=55),
            kind="command",
            command="show interfaces",
        )
        with (
            patch.object(selectors, "DB", "default"),
            patch.object(selectors, "_login_columns", return_value={"nasipaddress", "callingstationid"}),
            patch.object(selectors, "_LOGIN_COLS", {"offset": 0}),
            patch.object(session_log.radius, "nas_addresses", return_value=[(ip, "cisco")]),
            patch.object(session_log.radius, "namer", return_value=lambda ip: "Core"),
        ):
            batches = list(
                session_log.report_batches(since=now - timedelta(hours=2), until=now, now=now, include_open=True)
            )
        self.assertEqual([len(batch["sessions"]) for batch in batches], [0, 50, 50, 5])
        self.assertFalse(any(batch["unavailable"] for batch in batches))
        visits = [s for batch in batches for s in batch["sessions"]]
        self.assertTrue(all(s["status"] == "closed" and s["duration"] == 600 for s in visits))
        self.assertEqual([s["username"] for s in visits if s["commands"]], ["User-3"])

    def test_complete_radius_report_and_live_count_without_fixed_limits(self):
        """Real PostgreSQL reconstruction, index pages and dashboard candidate selection."""
        from django.db import connection
        from infrastructure.radius import selectors

        now = timezone.now()
        ip = "192.0.2.8"
        with connection.cursor() as cur:
            cur.execute("""CREATE TEMP TABLE radpostauth (
                username text, reply text, authdate timestamp, nasipaddress text, callingstationid text
            ) ON COMMIT DROP""")
            cur.execute("""CREATE TEMP TABLE radacct (
                username text, nasipaddress inet, acctstarttime timestamp, acctstoptime timestamp,
                acctupdatetime timestamp, callingstationid text, acctsessiontime integer, acctinterval integer
            ) ON COMMIT DROP""")
            cur.execute("""INSERT INTO radpostauth SELECT 'busy', 'Access-Accept',
                (now() AT TIME ZONE 'UTC') - (4*n+20) * interval '1 second', '192.0.2.8', '192.0.2.100'
                FROM generate_series(1, 4000) n""")
            cur.execute("""INSERT INTO radacct SELECT username, nasipaddress::inet, authdate,
                authdate + interval '1 second', NULL, callingstationid, 1, NULL FROM radpostauth""")
            # Accounting-only starts, including old ongoing sessions. No Access-Accept is retained.
            cur.execute("""INSERT INTO radacct SELECT 'active-' || n, '192.0.2.8'::inet,
                (now() AT TIME ZONE 'UTC') - (CASE WHEN n=1 THEN 72 ELSE 1 END) * interval '1 hour',
                NULL, (now() AT TIME ZONE 'UTC') - interval '1 minute', '192.0.2.101', NULL, 120
                FROM generate_series(1, 325) n""")
            cur.execute("""INSERT INTO radacct VALUES ('long-closed', '192.0.2.8',
                (now() AT TIME ZONE 'UTC') - interval '4 days', (now() AT TIME ZONE 'UTC') - interval '2 hours',
                NULL, '192.0.2.102', 338400, NULL)""")
        CommandEvent.objects.create(username="long-closed", device_ip=ip, source_ip="192.0.2.102",
                                    received_at=now - timedelta(hours=3), kind="command", command="show version")
        owner = User.objects.create_user(username="scale-admin", role="admin")
        self.client.force_login(owner)
        with (
            patch.object(selectors, "DB", "default"),
            patch.object(selectors, "_login_columns", return_value={"nasipaddress", "callingstationid"}),
            patch.object(selectors, "_LOGIN_COLS", {"offset": 0, "acct": {"acctinterval"}}),
            patch.object(session_log.radius, "nas_addresses", return_value=[(ip, "cisco")]),
            patch.object(session_log.radius, "namer", return_value=lambda ip: "Core"),
        ):
            live = session_log.active_sessions()
            self.assertEqual(len(live), 325)
            self.assertEqual(len({s["key"] for s in live}), 325)
            report = report_index.begin(owner.pk, report_index.scope_key({"hours": 24}), {})
            start = time.perf_counter()
            report_index.build(report, session_log, since=now-timedelta(hours=24), until=now,
                               now=now, include_open=True)
            elapsed = time.perf_counter() - start
            report.refresh_from_db()
            self.assertTrue(report.coverage["complete"])
            active = report_index.page(report, result="active", size=100)
            self.assertEqual((active["total"], active["pages"]), (325, 4))
            self.assertEqual(len(report_index.page(report, result="active", size=100, number=4)["sessions"]), 25)
            busy = report_index.page(report, user="busy", size=100)
            self.assertEqual((busy["total"], busy["pages"]), (4000, 40))
            self.assertEqual(len(report_index.page(report, user="busy", size=100, number=40)["sessions"]), 100)
            closed = report_index.page(report, user="long-closed")
            self.assertEqual(closed["total"], 1)
            self.assertEqual(closed["sessions"][0]["status"], "closed")
            self.assertEqual(closed["sessions"][0]["commands"], 1)
            print(f"RADIUS REPORT sessions={report.period['totals']['sessions']} active={len(live)} build_seconds={elapsed:.3f}")
