"""Real PostgreSQL audit paging, with synthetic logins in a disposable test table."""
from unittest.mock import patch

from django.db import connection
from django.test import TestCase

from infrastructure.accounts.models import User
from infrastructure.radius import selectors


class RadiusAuditPagingTests(TestCase):
    def setUp(self):
        self.client.force_login(User.objects.create_user(username="audit-admin", role="admin"))
        # CI need not install FreeRADIUS. Use the test database's temporary table and real SQL.
        with connection.cursor() as cur:
            cur.execute("""CREATE TEMP TABLE radpostauth (
                id bigint PRIMARY KEY, username varchar(64), reply varchar(32), authdate timestamp,
                nasipaddress varchar(45), nasidentifier varchar(64),
                calledstationid varchar(64), callingstationid varchar(64)
            ) ON COMMIT DROP""")
            cur.execute("""INSERT INTO radpostauth
                SELECT n, CASE WHEN n % 2 = 0 THEN 'even-user' ELSE 'odd-user' END,
                CASE WHEN n % 3 = 0 THEN 'Access-Reject' ELSE 'Access-Accept' END,
                (now() AT TIME ZONE 'UTC') - interval '1 hour',
                '192.0.2.10', 'lab-router', '', '192.0.2.20'
                FROM generate_series(1, 30000) n""")
        cols = {"nasipaddress", "nasidentifier", "calledstationid", "callingstationid"}
        for p in (
            patch.object(selectors, "DB", "default"),
            patch.object(selectors, "_login_columns", return_value=cols),
            patch.object(selectors, "_LOGIN_COLS", {"offset": 0}),
            patch.object(selectors.Nas.objects, "values_list", return_value=[("192.0.2.10", "Lab Router", "")]),
            patch("infrastructure.devices.queries.names_by_ip", return_value={"192.0.2.10": "Lab Router"}),
        ):
            p.start()
            self.addCleanup(p.stop)

    def test_report_counts_entire_period_across_pruning_without_revealing_viewer_names(self):
        from datetime import timedelta
        from django.utils import timezone
        from infrastructure.radius import services

        end = timezone.now().replace(second=0, microsecond=0)
        with connection.cursor() as cur:
            cur.execute("""CREATE TEMP TABLE radius_rejected_minute (
                minute timestamptz PRIMARY KEY, attempts bigint NOT NULL, checkpoint boolean NOT NULL) ON COMMIT DROP""")
            cur.execute("""INSERT INTO radpostauth (id,username,reply,authdate) VALUES
                (30001,'alice','Access-Accept',now()-interval '5 days'),
                (30002,'alice','Access-Reject',now()-interval '6 days'),
                (30003,'bob','Access-Reject',now()-interval '20 days')""")
        with patch.object(services, "DB", "default"), patch("infrastructure.scheduling.selectors.retention_cutoff", return_value=None):
            self.assertEqual(services.prune_old_logins(end), 2)
            self.assertEqual(services.prune_old_logins(end), 0)
        weekly = selectors.report_logins(end - timedelta(days=7), end, True)
        self.assertEqual(weekly["names"], ["alice", "even-user", "odd-user"])
        self.assertEqual((weekly["accepted"], weekly["rejected"]), (20001, 10001))
        monthly = selectors.report_logins(end - timedelta(days=30), end, False)
        self.assertEqual((monthly["names"], monthly["accepted_users"], monthly["rejected"]), ([], 3, 10002))
        self.assertFalse(monthly["complete"])
        with connection.cursor() as cur:
            cur.execute("UPDATE radius_rejected_minute SET checkpoint=true WHERE attempts>0")
        self.assertTrue(selectors.report_logins(end - timedelta(days=7), end, False)["complete"])
        from infrastructure.backups.summary_report import build_pdf
        pdf, _ = build_pdf("monthly", show_users=False)
        self.assertTrue(pdf.startswith(b"%PDF"))

    def page(self, **params):
        r = self.client.get("/api/radius/audit", params)
        self.assertEqual(r.status_code, 200)
        return r.json()

    def test_pages_and_stable_snapshot(self):
        first = self.page(size=100)
        self.assertEqual(len(first["logins"]), 100)
        self.assertEqual(first["pagination"], {
            "total": 30000, "page": 1, "pages": 300, "size": 100, "anchor": "30000",
        })
        self.assertEqual(first["summary"]["total"], 30000)
        with connection.cursor() as cur:
            cur.execute("INSERT INTO radpostauth SELECT 30001, username, reply, authdate, "
                        "nasipaddress, nasidentifier, calledstationid, callingstationid FROM radpostauth WHERE id=1")
        second = self.page(page=2, size=100, anchor=first["pagination"]["anchor"])
        self.assertEqual(second["logins"][0]["id"], "29900")
        self.assertEqual(second["pagination"]["total"], 30000)
        self.assertFalse({r["id"] for r in first["logins"]} & {r["id"] for r in second["logins"]})
        self.assertEqual(second["summary"]["total"], 30001)
        self.assertEqual(self.page()["logins"][0]["id"], "30001")
        last = self.page(page=999999, size=100, anchor="30000")
        self.assertEqual(last["pagination"]["page"], 300)
        self.assertEqual(last["logins"][-1]["id"], "1")

    def test_name_search_includes_matches_beyond_200_devices(self):
        names = {f"198.51.100.{i}": f"BranchNode-{i}" for i in range(1, 202)}
        with connection.cursor() as cur:
            cur.execute("""INSERT INTO radpostauth
                SELECT 30000 + n, 'amy', 'Access-Accept', now() AT TIME ZONE 'UTC',
                       '198.51.100.' || n, '', '', '' FROM generate_series(1, 201) n""")
        with patch("infrastructure.devices.queries.names_by_ip", return_value=names):
            result = self.page(q="branchnode", size=100, page=3)
        self.assertEqual(result["pagination"]["total"], 201)
        self.assertEqual(len(result["logins"]), 1)

    def test_filters_and_summary(self):
        data = self.page(q="Lab Router", result="reject", page=2, size=50)
        self.assertEqual(data["pagination"]["total"], 10000)
        self.assertEqual(len(data["logins"]), 50)
        self.assertTrue(all(r["reply"] == "Access-Reject" for r in data["logins"]))
        self.assertEqual(data["summary"]["total"], 30000)
        self.assertEqual(self.page(q="even-user", result="accept")["pagination"]["total"], 10000)
        self.assertEqual(self.page(q="unlikely-no-match")["pagination"]["total"], 0)
        self.assertEqual(len(self.page(size=20000)["logins"]), 10)
        legacy, on = selectors.recent_logins(limit=2)
        self.assertTrue(on)
        self.assertEqual(len(legacy), 2)
        self.assertNotIn("id", legacy[0])

    def test_search_matches_displayed_description_and_most_specific_network(self):
        nas = [("192.0.2.10", "192.0.2.10", "Campus Core"),
               ("198.51.100.0/24", "Branch Switches", ""),
               ("198.51.100.0/25", "West Wing", "")]
        with connection.cursor() as cur:
            cur.execute("""INSERT INTO radpostauth (id, username, reply, authdate, nasipaddress)
                VALUES (30001, 'amy', 'Access-Accept', now(), '198.51.100.10'),
                       (30002, 'tom', 'Access-Accept', now(), '198.51.100.200')""")
        with patch.object(selectors.Nas.objects, "values_list", return_value=nas):
            self.assertEqual(self.page(q="campus core")["logins"][0]["device"], "Campus Core")
            self.assertEqual(self.page(q="Lab Router")["pagination"]["total"], 30000)
            branch = self.page(q="branch switches")
            self.assertEqual(branch["pagination"]["total"], 1)
            self.assertEqual(branch["logins"][0]["device"], "Branch Switches")
            self.assertEqual(self.page(q="west wing")["logins"][0]["username"], "amy")


class NasRegistrationTests(TestCase):
    def test_ipv6_and_network_nas_restart_static_clients_once(self):
        from infrastructure.radius import services
        from types import SimpleNamespace

        with self.settings(RADIUS_DYNAMIC_CLIENTS=True), patch.object(services, "DB", "default"), \
                patch.object(services.selectors, "nas_exists", return_value=False), \
                patch.object(services.selectors, "distinct_roles", return_value=[]), \
                patch.object(services, "create_nas", return_value=SimpleNamespace(pk=1)), \
                patch.object(services, "set_nas_roles"), patch.object(services, "resync_devices"), \
                patch.object(services, "sync_firewall"), patch.object(services, "reload_radius", return_value=True) as reload:
            ipv4 = services.add_nas_devices("192.0.2.7", "router", "cisco")
            self.assertFalse(ipv4["restarted"])
            self.assertTrue(ipv4["reloaded"])
            reload.assert_not_called()
            both = services.add_nas_devices("2001:db8::7,192.0.2.8", "v6,v4", "cisco")
            self.assertTrue(both["restarted"])
            self.assertTrue(both["reloaded"])
            reload.assert_called_once()
            reload.reset_mock(return_value=True)
            reload.return_value = False
            failed = services.add_nas_devices("2001:db8:1::/64", "network", "cisco")
            self.assertTrue(failed["restarted"])
            self.assertFalse(failed["reloaded"])
            reload.assert_called_once()
