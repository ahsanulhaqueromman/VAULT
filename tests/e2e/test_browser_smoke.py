import os
import unittest
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import expect, sync_playwright


BASE_URL = os.environ.get("VAULT_E2E_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
ADMIN_USERNAME = os.environ.get("VAULT_E2E_ADMIN_USERNAME", "")
ADMIN_PASSWORD = os.environ.get("VAULT_E2E_ADMIN_PASSWORD", "")
VIEWER_USERNAME = os.environ.get("VAULT_E2E_VIEWER_USERNAME", "")
VIEWER_PASSWORD = os.environ.get("VAULT_E2E_VIEWER_PASSWORD", "")


class BrowserSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        missing = [name for name, value in (
            ("VAULT_E2E_ADMIN_USERNAME", ADMIN_USERNAME),
            ("VAULT_E2E_ADMIN_PASSWORD", ADMIN_PASSWORD),
            ("VAULT_E2E_VIEWER_USERNAME", VIEWER_USERNAME),
            ("VAULT_E2E_VIEWER_PASSWORD", VIEWER_PASSWORD),
        ) if not value]
        if missing:
            raise RuntimeError("Set the browser-test credentials: " + ", ".join(missing))

        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "browser"):
            cls.browser.close()
        if hasattr(cls, "playwright"):
            cls.playwright.stop()

    def setUp(self):
        self.context = self.browser.new_context(viewport={"width": 1440, "height": 900})
        self.page = self.context.new_page()
        self.page_errors = []
        self.page.on("pageerror", lambda error: self.page_errors.append(str(error)))

    def tearDown(self):
        self.context.close()

    def assert_no_page_errors(self):
        self.assertEqual(self.page_errors, [])

    def sign_in(self, username, password):
        self.page.goto(f"{BASE_URL}/dashboard", wait_until="domcontentloaded")
        if urlparse(self.page.url).path == "/login":
            self.page.locator("#username").fill(username)
            self.page.locator("#password").fill(password)
            self.page.locator("#submitBtn").click()
            self.page.wait_for_url("**/dashboard", timeout=15000)

        self.assertEqual(self.page.locator("body").get_attribute("data-page"), "dashboard")
        self.page.locator("#dashStatus").wait_for(state="visible", timeout=20000)

    def test_missing_offline_cursor_does_not_replay_notifications(self):
        self.page.route("**/api/notifications*", lambda route: route.fulfill(json={"items": []}))
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        result = self.page.evaluate("""() => {
            const received = [];
            const original = window.toast;
            window.toast = message => received.push(message);
            try {
                handleOfflineEvents({seq:0, events:[]});
                const offline = {seq:1, events:[{seq:1, kind:"down", name:"sample"}]};
                handleOfflineEvents(offline);
                handleOfflineEvents({seq:null, events:[]});
                handleOfflineEvents(offline);
                return [sessionStorage.getItem("vault.offline.seq"), received.length];
            } finally {window.toast = original}
        }""")
        self.assertEqual(result, ["1", 1])
        self.assert_no_page_errors()

    def test_audit_coverage_and_recovery(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        data = {"rows": [], "partial": True, "truncated": False, "limit": 1000}
        self.page.route("**/api/audit?*", lambda route: route.fulfill(json=data))
        self.page.goto(f"{BASE_URL}/logs")
        expect(self.page.locator("#auditCoverage")).to_contain_text("RADIUS history is unavailable")
        expect(self.page.locator("#auditList")).not_to_contain_text("No audit events")
        data["partial"] = False
        self.page.locator("#auditRefresh").click()
        expect(self.page.locator("#auditCoverage")).to_be_hidden()
        expect(self.page.locator("#auditList")).to_contain_text("No audit events")
        self.assert_no_page_errors()

    def test_radius_outage_filter_retry_and_failed_refresh(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        for path, prefix, search, add, data in (
            ("users", "radUser", "radQ", "radAddUser", {
                "users": [{"username": "sample", "level": "read-only", "active": True, "devices": []}],
                "levels": ["read-only"], "devices": [], "roles": [],
                "diagnostics": {"limit_violations": "unsupported", "disabled_accepted": "checked"},
                "disabled_accepted": [{"username": "sample", "count": 1, "last": "today"}],
            }),
            ("nas", "radNas", "radNasQ", "radAddNas", {
                "devices": [{"id": 1, "name": "sample", "nasname": "192.0.2.2", "vendor": "cisco"}],
                "vendors": [{"key": "cisco", "label": "Cisco"}], "roles": [],
            }),
        ):
            with self.subTest(directory=path):
                self.check_radius_directory(path, prefix, search, add, data)
        self.assert_no_page_errors()

    def check_radius_directory(self, path, prefix, search, add, data):
        def directory(route):
            if available:
                route.fulfill(json=data)
            else:
                route.fulfill(status=503, json={"error": "Service unavailable"})

        available = False
        self.page.route(f"**/api/radius/{path}", directory)
        self.page.goto(f"{BASE_URL}/radius/{path}")
        host = self.page.locator(f"#{prefix}List")
        retry = host.locator("[data-retry]")
        for width in (1440, 320):
            self.page.set_viewport_size({"width": width, "height": 900})
            retry.wait_for()
            self.page.locator(f"#{search}").fill("sample")
            expect(retry).to_be_visible()
            expect(self.page.locator(f"#{add}")).to_be_disabled()
            expect(host).not_to_contain_text("sample")
            expect(self.page.locator(f"#{prefix}Count")).not_to_contain_text("1 of 1")
            self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
            available = True
            retry.press("Enter")
            expect(host).to_contain_text("sample")
            expect(self.page.locator(f"#{add}")).to_be_enabled()
            if path == "users":
                expect(self.page.locator("#radDiagnostics")).to_contain_text("Device limits")
                expect(self.page.locator("#radDisabledWarn")).to_contain_text("sample")
            self.page.locator(f"#{search}").fill("absent")
            expect(host).to_contain_text("No matching")
            self.page.locator(f"#{search}").fill("")
            # Hold one refresh until the next request has failed.
            self.page.evaluate("""path => {
                const original = window.fetch;
                window.fetch = (...args) => {
                    if (!String(args[0]).includes('/api/radius/' + path)) return original(...args);
                    window.fetch = original;
                    return new Promise(resolve => { window.finishOld = body =>
                        resolve(new Response(JSON.stringify(body), {headers:{'Content-Type':'application/json'}})) });
                };
            }""", path)
            self.page.locator(f"#{prefix}Refresh").click()
            self.page.wait_for_function("() => !!window.finishOld", timeout=3000)
            available = False
            self.page.locator(f"#{prefix}Refresh").click()
            retry.wait_for()
            self.page.evaluate("body => { window.finishOld(body); delete window.finishOld }", data)
            self.page.locator(f"#{search}").fill("sample")
            expect(retry).to_be_visible()
        available = True
        data["users" if path == "users" else "devices"] = []
        data.update(diagnostics={"limit_violations": "checked", "disabled_accepted": "not_applicable"},
                    disabled_accepted=[])
        retry.click()
        expect(host).to_contain_text("No RADIUS users yet" if path == "users" else "No NAS devices yet")
        if path == "users":
            expect(self.page.locator("#radDiagnostics")).to_be_hidden()

    def test_authentication_audit_requests_server_pages(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        queries = []
        def audit(route):
            query = parse_qs(urlparse(route.request.url).query)
            queries.append(query)
            size, page = int(query["size"][0]), int(query["page"][0])
            total = 35 if query.get("q") else 30000
            start = (page - 1) * size
            rows = [{"id": str(i), "ts": "26 Dec 2026, 12:00 PM", "username": f"user-{i}",
                     "nas_ip": "192.0.2.10", "device": "Lab Router", "from_ip": "192.0.2.20",
                     "reply": "Access-Accept"} for i in range(start, min(total, start + size))]
            route.fulfill(json={"logins": rows, "device_logging": True, "period": {"label": "today"},
                                "summary": {"total": 30000, "accepted": 30000, "rejected": 0,
                                            "users": 30000, "devices": 1, "device_logging": True},
                                "pagination": {"total": total, "page": page, "size": size,
                                               "pages": (total + size - 1) // size, "anchor": "30000"}})
        self.page.route("**/api/radius/audit?*", audit)
        self.page.goto(f"{BASE_URL}/radius/audit")
        pager = self.page.locator("#radLoginList .pager")
        pager.wait_for()
        self.assertEqual(self.page.locator("#radLoginList tbody tr").count(), 10)
        self.assertIn("30,000", pager.inner_text())
        with self.page.expect_response(lambda r: "/api/radius/audit?" in r.url and "page=2" in r.url):
            pager.get_by_role("button", name="Next").click()
        self.page.locator("#radLoginList tbody tr").first.get_by_text("user-10", exact=True).wait_for()
        self.assertEqual(queries[-1]["anchor"], ["30000"])
        pager.get_by_label("Rows per page").select_option("100")
        expect(self.page.locator("#radLoginList tbody tr")).to_have_count(100)
        self.page.locator("#radLoginQ").fill("lab")
        expect(self.page.locator("#radLoginList tbody tr")).to_have_count(35)
        self.assertEqual(queries[-1]["page"], ["1"])
        self.assertNotIn("anchor", queries[-1])
        expect(self.page.locator("#radLoginList")).not_to_have_attribute("aria-busy", "true")
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 361)
        self.assert_no_page_errors()

    def test_session_log_warns_when_history_is_partial(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        partial = [True]
        self.page.route("**/api/radius/commands?*", lambda route: route.fulfill(json={
            "receiver": {"seen": True, "running": True, "port": 514},
            "sources": [{"ip": "192.0.2.10", "device": "Lab Router", "received": 20, "recognized": 18}],
            "period": {"label": "today"},
        }))
        self.page.route("**/api/radius/commands/sessions?*", lambda route: route.fulfill(json={
            "sessions": [], "totals": {"sessions": 0}, "truncated": partial[0],
            "period": {"label": "today"},
        }))
        self.page.goto(f"{BASE_URL}/radius/commands")
        expect(self.page.locator("#cmdStatus .cmd-coverage")).to_contain_text("Partial session history")
        expect(self.page.locator("#cmdFreshness")).to_contain_text("Updated")
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 361)
        partial[0] = False
        self.page.locator("#cmdRefresh").click()
        expect(self.page.locator("#cmdStatus .cmd-coverage")).to_have_count(0)
        self.assert_no_page_errors()

    def test_admin_can_load_dashboard_settings_and_change_theme(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.assertIn("r-admin", self.page.locator("body").get_attribute("class"))
        self.assertTrue(self.page.locator("#pageName").inner_text())

        settings_response = self.page.goto(f"{BASE_URL}/settings")
        self.assertEqual(settings_response.status, 200)
        self.assertEqual(self.page.locator("body").get_attribute("data-page"), "settings")

        cards = self.page.locator("#settings .schedule-card")
        self.assertGreater(cards.count(), 0)
        for card in cards.all():
            self.assertIn(card.evaluate("(el) => getComputedStyle(el, '::before').content"), ("none", "normal"))
            self.assertEqual(card.evaluate("(el) => getComputedStyle(el).borderLeftWidth"), "1px")

        self.page.locator("#userMenu summary").click()
        self.page.locator("#themeBtn").click()
        self.assertEqual(self.page.locator("html").get_attribute("data-theme"), "light")
        self.assertEqual(self.page.evaluate("localStorage.getItem('dbms_theme')"), "light")

        self.page.locator("#themeBtn").click()
        self.assertEqual(self.page.locator("html").get_attribute("data-theme"), "dark")
        self.page.reload()
        self.assertEqual(self.page.locator("html").get_attribute("data-theme"), "dark")
        self.assert_no_page_errors()

    def test_dashboard_views_and_port_search(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.locator("#dashStatus").wait_for(state="visible")
        self.assertEqual(self.page.locator('#dashboard a[href$="#add"]').count(), 0)
        self.assertTrue(self.page.locator('.network-actions a[href="/devices"]').is_visible())
        self.assertTrue(self.page.locator('.network-actions a[href="/backups#search"]').is_visible())
        self.assertTrue(self.page.locator("#sshCard").is_visible())
        self.assertLess(self.page.locator("#sshCard").bounding_box()["y"],
                        self.page.locator("#attention").bounding_box()["y"])
        self.page.locator("#dashPorts").click()
        self.assertTrue(self.page.locator("#portsDialog").is_visible())
        self.page.keyboard.press("Escape")

        self.page.locator("#kpis [data-hardware]").click()
        self.assertTrue(self.page.locator("#hardwareView").is_visible())
        self.page.set_viewport_size({"width": 360, "height": 800})
        for view in ("backupView", "systemView", "networkTrends"):
            button = self.page.locator(f'.network-tabs [aria-controls="{view}"]')
            button.click()
            self.assertEqual(button.get_attribute("aria-pressed"), "true")
            self.assertEqual(self.page.locator(".network-view:visible").count(), 1)
            self.assertTrue(self.page.locator(f"#{view}").is_visible())
            self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        self.page.locator("#trendMetric").select_option("latency")
        self.assertIn("Average ping", self.page.locator("#upSub").inner_text())
        self.assertTrue(self.page.locator("#rtt").is_visible())
        self.assertNotIn("Ping latency (P95)", self.page.locator("#networkReadings").inner_text())
        for target in ("dashSnmp", "age", "snmpUnpolled"):
            self.page.locator(f'#networkReadings button[aria-controls="{target}"]').first.click()
            self.assertTrue(self.page.locator(f"#{target}").is_visible())
        self.assertTrue(self.page.locator("#hardwareView").is_visible())
        self.assertTrue(self.page.locator("#snmpUnpolled").inner_text())
        self.assert_no_page_errors()

    def test_latest_six_alerts_exclude_routine_local_logins(self):
        routine_only = False

        def device(n):
            return {"id": n, "name": f"sw-{n}", "ip": f"192.0.2.{n}", "ts": f"2026-12-21 09:{n:02}:00"}

        def login(n, user):
            row = device(n)
            return {**row, "device_id": n, "device_ip": row["ip"], "username": user, "at": row["ts"]}

        def dashboard(route):
            response = route.fetch()
            data = response.json()
            data.update(total=20, unsaved=None, ping_seconds=300, ping=[
                {"ts": device(1)["ts"], "up": 16, "total": 20, "avg_ms": 8},
                {"ts": device(2)["ts"], "up": 0, "total": 0, "avg_ms": None},
                {"ts": device(3)["ts"], "up": 18, "total": 20, "avg_ms": 14},
            ], attention={
                "offline": [device(9), device(1)], "offline_count": 2,
                "failed": [{**device(i), "message": "Timed out. Raise DBMS_COMMAND_TIMEOUT if needed."}
                           for i in (8, 6, 4, 3, 2)], "failed_count": 5,
                "reboots": {"count": 1, "rows": [{**device(5), "device_id": 5, "reboot_detected_at": device(5)["ts"]}]},
            }, break_glass={"count": 1, "rows": [login(7, "eca-admin")], "separate": {
                "users": ["_OPS_", "_SYSTEM_", "eca"], "count": 143,
                "rows": [login(16, "_OPS_"), login(15, "_SYSTEM_"), login(14, "eca")]}})
            if routine_only:
                data["attention"] = {"offline_count": 0, "failed_count": 0}
                data["break_glass"].update(count=0, rows=[])
            route.fulfill(response=response, json=data)

        self.page.route("**/api/dashboard", dashboard)
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.assertEqual(self.page.locator("#trendAverage").inner_text(), "85.0%")
        self.page.locator("#trendMetric").select_option("latency")
        self.assertEqual(self.page.locator("#trendAverage").inner_text(), "11.0 ms")
        chart = self.page.locator("#chUp [role=slider]")
        chart.press("Home")
        self.assertIn("8 ms", chart.get_attribute("aria-valuetext"))
        chart.press("ArrowRight")
        self.assertIn("No reading", self.page.locator(".trend-tip").inner_text())
        chart.press("End")
        self.assertIn("14 ms", self.page.locator(".trend-tip").inner_text())
        chart.press("Escape")
        self.assertTrue(self.page.locator(".trend-tip").is_hidden())
        self.assertEqual(self.page.locator("#alertsJump").inner_text(), "9 alerts")
        self.assertEqual(self.page.locator("#dashBrief").inner_text(), "2 devices are offline and 5 backups failed.")
        self.page.locator("#alertsJump").click()
        self.assertIn("Timed out.", self.page.locator("#attention").inner_text())
        self.assertNotIn("DBMS_COMMAND_TIMEOUT", self.page.locator("#attention").inner_text())
        rows = self.page.locator("#attention li a")
        self.assertEqual([a.get_attribute("href") for a in rows.all()],
                         ["/devices/9", "/devices/8", "/devices/7", "/devices/6", "/devices/5#snmp", "/devices/4"])
        self.assertIn("6 of 9 open", self.page.locator("#dashStatus").inner_text())
        self.assertEqual(self.page.locator("#localLogins").count(), 0)
        self.assertNotIn("_OPS_", self.page.locator("#alertsPanel").inner_text())
        self.page.locator("#alertFilter").select_option("Backups")
        self.assertEqual(rows.count(), 5)
        self.page.locator("#alertFilter").select_option("Access")
        self.assertEqual(rows.count(), 1)
        self.assertIn("eca-admin", rows.first.inner_text())
        self.assertEqual(self.page.locator("#attention [data-bg-ack]").count(), 1)
        self.page.set_viewport_size({"width": 320, "height": 720})
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        routine_only = True
        self.page.locator("#dashRefresh").click()
        self.page.locator("#dashStatus").filter(has_text="All clear").wait_for()
        self.assertTrue(self.page.locator("#alertsJump").is_hidden())
        self.assertTrue(self.page.locator("#alertFilter").is_hidden())
        self.assertIn("No active alerts", self.page.locator("#attention").inner_text())
        self.assert_no_page_errors()

    def test_unpolled_devices_can_be_opened_from_the_dashboard(self):
        rows = [{"id": i, "name": f"sw-{i}", "ip": f"192.0.2.{i}", "poll_failed": i == 1} for i in range(1, 12)]
        first = {"rows": rows[:10], "total": 11, "page": 1, "pages": 2, "size": 10}

        def dashboard(route):
            response = route.fetch()
            data = response.json()
            data["snmp"].update(unpolled=first, polled=1, failed=1)
            data["total"] = 11
            route.fulfill(response=response, json=data)

        self.page.route("**/api/dashboard", dashboard)
        self.page.route("**/api/snmp/unpolled?*", lambda route: route.fulfill(
            json={**first, "page": 2, "rows": rows[10:]}))
        self.page.set_viewport_size({"width": 375, "height": 812})
        self.sign_in(VIEWER_USERNAME, VIEWER_PASSWORD)
        tile = self.page.locator('#networkReadings [aria-controls="snmpUnpolled"]')
        self.assertIn("11 devices", tile.inner_text())
        self.assertIn("1 failed", tile.inner_text())
        self.assertIn("sw-1", tile.inner_text())
        tile.press("Enter")
        first_device = self.page.locator('#snmpUnpolled a[href="/devices/1#snmp"]')
        self.assertIn("192.0.2.1", first_device.inner_text())
        self.assertIn("Poll failed", first_device.inner_text())
        self.assertIn("Never polled", self.page.locator('#snmpUnpolled a[href="/devices/2#snmp"]').inner_text())
        self.page.locator('#snmpUnpolled [data-pg="2"]').click()
        self.page.locator('#snmpUnpolled a[href="/devices/11#snmp"]').wait_for()
        tile.click()
        first_device.wait_for()
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        self.assert_no_page_errors()

    def test_inventory_action_menu_pauses_and_resumes_backups(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        device = {"id": 1, "name": "Core", "ip": "192.0.2.1", "port": 22,
                  "device_type": "cisco_ios", "last_status": "SUCCESS", "backup_enabled": True}
        data = {"rows": [device], "page": 1, "pages": 1, "size": 10, "total": 1, "ping": {},
                "counts": {"all": 1, "online": 0, "offline": 0, "failed": 0}}
        attempts = []
        def toggle(route):
            body = route.request.post_data_json
            attempts.append(body)
            device["backup_enabled"] = body["enabled"]
            route.fulfill(json={"ok": True, "backup_enabled": body["enabled"], "backup": "paused" if not body["enabled"] else "not_needed", "job": None})
        self.page.route("**/api/devices?*", lambda route: route.fulfill(json=data))
        self.page.route("**/api/ping*", lambda route: route.fulfill(json={}))
        self.page.route("**/api/devices/1/backup-enabled", toggle)
        self.page.goto(f"{BASE_URL}/devices")
        menu_button = self.page.locator("#devList .menu-btn").first
        action = self.page.locator('#rowMenu [data-do="backup-toggle"]')
        menu_button.click()
        expect(action).to_have_text("Pause backups")
        self.assertEqual(action.evaluate("(el) => el.previousElementSibling.dataset.do"), "edit")
        action.click()
        expect(self.page.locator("#devList td.st")).to_have_text("Paused")
        self.assertEqual(attempts, [{"enabled": False}])
        self.page.set_viewport_size({"width": 360, "height": 780})
        menu_button.click()
        expect(action).to_have_text("Resume backups")
        action.click()
        expect(self.page.locator("#devList td.st")).not_to_have_text("Paused")
        self.assertEqual(attempts, [{"enabled": False}, {"enabled": True}])
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        self.assert_no_page_errors()

    def test_device_backup_pause_control_preserves_saved_versions_and_snmp_view(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        device = {"id": 1, "name": "Core", "ip": "192.0.2.1", "device_type": "cisco_ios",
                  "backup_enabled": True, "last_status": "SUCCESS"}
        fixtures = {
            "/api/devices/1": device,
            "/api/backup-tree/1": {"device": "Core", "years": []},
            "/api/backups/Core": [{"file": "2026/12/21/Core.txt", "time": "2026-12-21 12:30:00", "size": 1500}],
            "/api/snmp/devices/1": {"enabled": True, "last_status": "OK"},
            "/api/snmp/devices/1/live": {"interfaces": []},
        }
        for path in fixtures:
            self.page.route(f"**{path}", lambda route: route.fulfill(json=fixtures[urlparse(route.request.url).path]))
        def toggle(route):
            device["backup_enabled"] = route.request.post_data_json["enabled"]
            route.fulfill(json={"ok": True, "backup_enabled": device["backup_enabled"],
                                "backup": "not_needed" if device["backup_enabled"] else "paused", "job": None})
        self.page.route("**/api/devices/1/backup-enabled", toggle)
        self.page.goto(f"{BASE_URL}/devices/1")
        button = self.page.locator("#dpBackupToggle")
        expect(button).to_have_text("Pause backups")
        expect(self.page.locator("#dpGroup")).to_contain_text("1 saved version")
        button.click()
        expect(button).to_have_text("Resume backups")
        expect(self.page.locator("#dpBackupPaused")).to_be_visible()
        expect(self.page.locator("#dpGroup")).to_contain_text("1 saved version")
        self.page.locator("#dpTabBtnSnmp").click()
        expect(self.page.locator("#dpTabSnmp")).to_be_visible()
        button.click()
        expect(button).to_have_text("Pause backups")
        self.page.locator("#dpTabBtnBackups").click()
        expect(self.page.locator("#dpBackupPaused")).to_be_hidden()
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 361)
        self.assert_no_page_errors()

    def test_device_backup_header_compares_previous_and_selected_versions(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        files = [{"file": f"2026/12/{day}/Core_{day}.txt", "time": f"2026-12-{day} 12:30:00", "size": 1500}
                 for day in (21, 20, 18, 17)]
        fixtures = {
            "/api/devices/1": {"id": 1, "name": "Core", "ip": "192.0.2.1", "device_type": "cisco_ios"},
            "/api/backup-tree/1": {"device": "Core", "years": []},
            "/api/backups/Core": files[:1],
            "/api/snmp/devices/1": {"enabled": False},
            "/api/snmp/devices/1/live": {"interfaces": []},
        }
        for path in fixtures:
            self.page.route(f"**{path}", lambda route: route.fulfill(json=fixtures[urlparse(route.request.url).path]))
        self.page.route("**/api/diff/Core?*", lambda route: route.fulfill(
            content_type="text/plain", body="--- older\n+++ newer\n-old\n+new"))
        self.page.goto(f"{BASE_URL}/devices/1")
        quick = self.page.locator("#dpGroup h3 #dpCompare")
        quick.wait_for()
        self.assertTrue(quick.is_disabled())
        self.assertTrue(self.page.locator("#dpCompareHint").is_visible())

        def compare(button, older, newer):
            with self.page.expect_request("**/api/diff/Core?*") as req:
                button.click()
            self.assertEqual(parse_qs(urlparse(req.value.url).query),
                             {"a": [files[older]["file"]], "b": [files[newer]["file"]]})
            self.assertEqual(self.page.locator("#vBody .l.a").inner_text(), "+new")
            self.assertEqual(self.page.locator("#vBody .l.r").inner_text(), "-old")
            self.page.locator("#vClose").click()

        fixtures["/api/backups/Core"] = files[:2]
        self.page.reload()
        compare(quick, 1, 0)
        self.assertEqual(self.page.locator("#dpChooseVersions").count(), 0)
        fixtures["/api/backups/Core"] = files
        self.page.set_viewport_size({"width": 320, "height": 720})
        self.page.reload()
        self.page.locator("#dpChooseVersions").click()
        self.page.locator("#dpNewer").select_option("1")
        self.assertEqual(self.page.locator("#dpOlder option").count(), 2)
        self.page.locator("#dpOlder").select_option("3")
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        compare(self.page.locator("#dpCompareForm button"), 3, 1)
        self.page.locator("#dpNewer").press("Escape")
        self.assertTrue(self.page.locator("#dpCompareForm").is_hidden())
        self.assert_no_page_errors()

    def open_live_ports(self, ports, snmp=None):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        physical = [p for p in ports if p["is_physical"]]
        fixtures = {
            "/api/devices/1": {"id": 1, "name": "Core", "ip": "192.0.2.1", "device_type": "cisco_ios"},
            "/api/backup-tree/1": {"device": "Core", "years": []},
            "/api/backups/Core": [],
            "/api/snmp/devices/1": {"enabled": True, "effective_profile_name": "test", "last_status": "OK",
                                    **(snmp or {})},
            "/api/snmp/devices/1/live": {"interfaces": ports, "port_count": len(physical),
                                         "ports_up": sum(p["oper_status"] == "up" for p in physical)},
        }
        def serve_fixture(route):
            route.fulfill(json=fixtures[urlparse(route.request.url).path])

        for path in fixtures:
            self.page.route(f"**{path}", serve_fixture)
        self.page.route("**/api/snmp/devices/1/live?fresh=1", serve_fixture)
        self.page.goto(f"{BASE_URL}/devices/1#snmp")
        rows = self.page.locator("#snmpIfTableWrap tbody tr")
        rows.first.wait_for()
        return rows

    def test_ios_xr_power_inventory_and_missing_access(self):
        snmp = {"model_name": "ASR-9006-DC", "has_override": True, "has_community_override": True}
        self.open_live_ports([{"name": "Gi0/0/1", "is_physical": True, "admin_status": "up",
                               "oper_status": "up"}], snmp)
        tile = self.page.locator(".snmp-health-tile.is-psu")
        tile.get_by_text("No PSU data").wait_for()
        self.assertIn("SystemOwner access for the device override", tile.text_content())
        self.page.route("**/api/snmp/devices/1", lambda route: route.fulfill(json={
            **snmp, "enabled": True, "last_status": "OK",
            "psu_detail": "0/PS0/M0/SP: PRESENT, 0/PS0/M1/SP: PRESENT",
        }))
        self.page.reload()
        tile.get_by_text("Inventory only").wait_for()
        self.assertEqual(tile.locator(".snmp-metric b").text_content(), "2")
        self.assertEqual(tile.get_by_text("Present", exact=True).count(), 2)
        self.assertIn("Power state unavailable", tile.text_content())
        self.assertNotRegex(tile.text_content(), r"\b(ON|DOWN)\b")

    def test_live_ports_sort_before_paging_and_keep_missing_readings_last(self):
        ports = [{"name": f"Gi0/0/{n}", "is_physical": True, "admin_status": "up", "oper_status": "up",
                  "alias": {2: "Core 10", 3: "Core 2"}.get(n, ""),
                  "speed_mbps": {2: 100, 3: 1000, 4: 10000}.get(n),
                  "tx_power_dbm": {2: 0, 3: -12.5}.get(n), "rx_power_dbm": {3: -5, 4: -26}.get(n)}
                 for n in (10, 1, 4, 5, 6, 7, 8, 9, 11, 12, 3, 2)]
        rows = self.open_live_ports(ports)
        table = self.page.locator("#snmpIfTableWrap")
        first = rows.first.locator("td:first-child b")
        table.get_by_role("button", name="Next").click()
        heading = table.locator('[data-sort="interface"]')
        heading.click()
        self.assertEqual(heading.get_attribute("aria-sort"), "ascending")
        self.assertEqual(rows.locator("td:first-child b").all_text_contents(),
                         [f"Gi0/0/{i}" for i in range(1, 11)])
        self.page.keyboard.press("Enter")
        self.assertEqual(heading.get_attribute("aria-sort"), "descending")
        self.assertEqual(first.inner_text(), "Gi0/0/12")
        self.page.set_viewport_size({"width": 320, "height": 720})
        for key, low, high in (("description", 3, 2), ("speed", 2, 4), ("tx", 3, 2), ("rx", 4, 3)):
            control = table.locator(f'[data-sort="{key}"]')
            control.click()
            self.assertEqual(first.inner_text(), f"Gi0/0/{low}")
            control.click()
            self.assertEqual(first.inner_text(), f"Gi0/0/{high}")
        self.page.locator('[data-if-flt="optical"]').click()
        self.assertEqual(rows.locator("td:first-child b").all_text_contents(), ["Gi0/0/3", "Gi0/0/4", "Gi0/0/2"])
        self.page.locator("#snmpIfQ").fill("Core")
        self.page.locator("[data-snmp-live-fresh]").click()
        rows.first.wait_for()
        self.assertEqual(rows.locator("td:first-child b").all_text_contents(), ["Gi0/0/3", "Gi0/0/2"])
        self.assert_no_page_errors()

    def test_device_port_down_includes_admin_down_and_preserves_status(self):
        states = [("up", "up"), ("up", "down"), ("down", "down"), ("up", "unknown"),
                  ("up", "testing"), ("up", "dormant"), ("up", "notPresent"), ("up", "lowerLayerDown")]
        ports = [{"name": f"Gi0/0/{i}", "admin_status": admin, "oper_status": oper, "is_physical": True}
                 for i, (admin, oper) in enumerate(states)]
        ports.append({"name": "Vlan1", "admin_status": "up", "oper_status": "down", "is_physical": False})
        rows = self.open_live_ports(ports)
        self.assertEqual(self.page.locator("#dpTabBtnSnmp > span").first.inner_text(), "Hardware & Ports")
        self.assertEqual(self.page.locator(".snmp-card-panel .snmp-title .snmp-pill").inner_text(), "OK")
        self.assertEqual(rows.count(), len(ports))
        for key, label in (("status", "admin down"), ("protocol", "dormant")):
            heading = self.page.locator(f'#snmpIfTableWrap [data-sort="{key}"]')
            heading.click()
            column = 3 if key == "status" else 4
            self.assertEqual(rows.first.locator(f"td:nth-child({column})").inner_text(), label)
            heading.click()
            self.assertEqual(rows.first.locator(f"td:nth-child({column})").inner_text(), "up")
        for column in (3, 4):
            cells = rows.locator(f"td:nth-child({column})")
            self.assertEqual(cells.evaluate_all("cells => cells.map(c => c.title)"), [""] * len(ports))
        self.page.set_viewport_size({"width": 320, "height": 700})
        self.page.locator("[data-snmp-jump]").click()
        self.assertTrue(self.page.locator(".snmp-ports-card").evaluate("e => e === document.activeElement"))
        for column in (1, 3, 4):
            heading = self.page.locator(f"#snmpIfTableWrap th:nth-child({column})").bounding_box()
            cell = rows.first.locator(f"td:nth-child({column})").bounding_box()
            self.assertAlmostEqual(heading["x"], cell["x"], delta=1)
        self.assertEqual(self.page.locator('[data-if-flt="disabled"]').count(), 0)
        self.assertEqual(self.page.locator('[data-if-flt="down"]').inner_text(), "Down (3)")
        self.assertIn("1 Up / 3 Down / 4 Other", self.page.locator(".snmp-ports-card .snmp-title").inner_text())
        for key, expected in [("up", ["up"]), ("down", ["down", "admin down", "down"]),
                              ("other", ["unknown", "testing", "dormant", "notPresent"])]:
            chip = self.page.locator(f'[data-if-flt="{key}"]')
            chip.click()
            self.assertEqual(chip.get_attribute("aria-pressed"), "true")
            self.assertCountEqual(rows.locator("td:nth-child(3)").all_text_contents(), expected)
            if key == "down":
                self.assertEqual(rows.locator("td:nth-child(4)").all_text_contents(), ["down"] * 3)
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        self.assert_no_page_errors()

    def test_mobile_inventory_filter_and_bulk_selection(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.set_viewport_size({"width": 360, "height": 780})
        device = {"id": 1, "name": "Core", "ip": "192.0.2.1", "device_type": "cisco_ios", "status": "FAILED"}
        data = {"rows": [device], "page": 1, "pages": 1, "size": 10, "total": 1, "ping": {},
                "counts": {"all": 1, "online": 0, "offline": 0, "failed": 1}}
        self.page.route("**/api/devices?*", lambda route: route.fulfill(json=data))
        self.page.route("**/api/ping*", lambda route: route.fulfill(json={}))
        with self.page.expect_request("**/api/devices?*filter=failed*"):
            self.page.goto(f"{BASE_URL}/devices?filter=failed")
        checkbox = self.page.locator("#devList input.sel").first
        checkbox.wait_for(state="attached")
        self.assertEqual(self.page.locator("#devChips .on").get_attribute("data-f"), "failed")
        self.assertFalse(checkbox.is_visible())
        self.page.locator("#moreBtn").click()
        self.assertTrue(self.page.locator('[data-proxy="runAll"]').is_visible())
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        self.page.keyboard.press("Escape")
        self.page.locator("#devSelectMode").click()
        checkbox.check()
        self.assertTrue(self.page.locator("#selBar").is_visible())
        self.page.locator("#devSelectMode").click()
        self.assertFalse(checkbox.is_checked())
        self.assertFalse(self.page.locator("#selBar").is_visible())
        self.page.locator('#devChips [data-f="all"]').click()
        self.assertNotIn("filter=", self.page.url)
        self.assert_no_page_errors()

    def test_maintenance_dialog_start_update_cancel_and_end(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        device = {"id": 1, "name": "Campus distribution switch", "ip": "192.0.2.1",
                  "device_type": "cisco_ios", "maintenance_until": None}
        data = {"rows": [device], "page": 1, "pages": 1, "size": 10, "total": 1, "ping": {},
                "counts": {"all": 1, "online": 0, "offline": 0, "failed": 0}}
        attempts = []
        def maintenance(route):
            payload = route.request.post_data_json
            attempts.append(payload)
            device["maintenance_until"] = "2026-12-26T12:00:00Z" if payload["minutes"] else None
            route.fulfill(json={})

        self.page.route("**/api/devices?*", lambda route: route.fulfill(json=data))
        self.page.route("**/api/ping*", lambda route: route.fulfill(json={}))
        self.page.route("**/api/devices/1/maintenance", maintenance)
        self.page.goto(f"{BASE_URL}/devices")
        dialog = self.page.locator("#maintDialog")

        def open_dialog():
            self.page.locator("#devList .menu-btn").first.click()
            self.page.locator('#rowMenu [data-do="maintenance"]').click()
            expect(dialog).to_be_visible()
            expect(dialog.locator("#maintDevice")).to_have_text(device["name"])
            expect(dialog.locator("#maintAddress")).to_have_text(device["ip"])
            self.assertTrue(dialog.locator("#maintMinutes").evaluate("el => el === document.activeElement"))
            self.assertTrue(dialog.evaluate("el => el.scrollWidth <= el.clientWidth"))
            self.assertTrue(dialog.locator("#saveMaint").evaluate("el => el.offsetHeight >= 44"))

        open_dialog()
        expect(dialog.locator("#maintStatus")).to_have_text("Not in maintenance")
        expect(dialog.locator("#maintUntil")).to_be_hidden()
        expect(dialog.locator("#endMaint")).to_be_hidden()
        expect(dialog.get_by_text("Operations continue")).to_be_visible()
        expect(dialog.locator("#maintMinutes")).to_have_value("60")
        dialog.get_by_role("button", name="Cancel").click()
        expect(dialog).to_be_hidden()
        self.assertEqual(attempts, [])
        open_dialog()
        self.page.keyboard.press("Escape")
        expect(dialog).to_be_hidden()
        self.assertEqual(attempts, [])
        open_dialog()
        dialog.locator("#maintMinutes").select_option("30")
        dialog.get_by_role("button", name="Start maintenance").click()
        expect(dialog).to_be_hidden()
        self.assertEqual(attempts, [{"minutes": 30}])

        self.page.set_viewport_size({"width": 320, "height": 720})
        self.page.emulate_media(color_scheme="dark")
        open_dialog()
        expect(dialog.locator("#maintStatus")).to_have_text("Maintenance active")
        expect(dialog.locator("#maintUntil")).to_contain_text("Current window ends")
        expect(dialog.locator("#endMaint")).to_be_visible()
        dialog.locator("#maintMinutes").select_option("120")
        dialog.get_by_role("button", name="Update duration").click()
        expect(dialog).to_be_hidden()
        open_dialog()
        dialog.locator("#endMaint").click()
        expect(dialog).to_be_hidden()
        self.assertEqual(attempts, [{"minutes": 30}, {"minutes": 120}, {"minutes": 0}])
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        self.assert_no_page_errors()

    def test_mobile_port_directory_and_maintenance(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.set_viewport_size({"width": 320, "height": 720})
        device = {"id": 1, "name": "Core", "ip": "192.0.2.1", "device_type": "cisco_ios",
                  "maintenance_until": "2026-01-01T12:00:00Z"}
        data = {"rows": [device], "page": 1, "pages": 1, "size": 10, "total": 1, "ping": {},
                "counts": {"all": 1, "online": 0, "offline": 0, "failed": 0}}
        port = {"device_id": 1, "device__name": "Core", "device__ip": "192.0.2.1", "name": "Gi0/1",
                "description": "Campus uplink", "admin": "down", "oper": "down", "polled_at": "2026-01-01T12:00:00Z"}
        self.page.route("**/api/devices?*", lambda route: route.fulfill(json=data))
        self.page.route("**/api/ping*", lambda route: route.fulfill(json={}))
        self.page.route("**/api/ports?*", lambda route: route.fulfill(json={"rows": [port], "total": 1, "indexed": 1}))
        self.page.route("**/api/devices/1/maintenance", lambda route: route.fulfill(json={}))
        self.page.goto(f"{BASE_URL}/devices")
        self.page.locator("#devList .menu-btn").first.click()
        self.page.locator('#rowMenu [data-do="maintenance"]').click()
        self.assertEqual(self.page.locator("#endMaint").inner_text(), "End now")
        with self.page.expect_request("**/api/devices/1/maintenance") as sent:
            self.page.locator("#endMaint").click()
        self.assertEqual(sent.value.post_data_json, {"minutes": 0})
        self.page.locator("#findPorts").click()
        finder = self.page.locator("#portsDialog")
        self.assertTrue(self.page.locator("#portTerm").evaluate("el => el === document.activeElement"))
        with self.page.expect_request("**/api/ports?*") as example:
            finder.get_by_role("button", name="Uplink").click()
        self.assertEqual(parse_qs(urlparse(example.value.url).query), {"q": ["Uplink"], "offset": ["0"]})
        finder.locator(".port-result").wait_for()
        self.assertEqual(finder.locator(".port-summary strong").inner_text(), "1 matching port")
        self.page.fill("#portTerm", "Campus")
        self.assertTrue(finder.locator("#portResults").is_hidden())
        self.page.locator("#portTerm").press("Enter")
        result = self.page.locator(".port-result")
        self.assertIn("admin down / down", result.inner_text())
        self.assertEqual(result.get_attribute("href"), "/devices/1?port=Gi0%2F1#snmp")
        self.assertTrue(finder.evaluate("el => el.scrollWidth <= el.clientWidth"))
        finder.get_by_role("button", name="Close", exact=True).click()
        self.assertFalse(finder.is_visible())
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        self.assert_no_page_errors()

    def test_mobile_backup_views_and_report_export(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.set_viewport_size({"width": 320, "height": 720})
        latest = {"file": "core.txt", "size": 500, "time": "2026-01-01 12:00:00"}
        data = [{"name": "Core", "count": 2, "latest": latest, "previous": "prev.txt"},
                {"name": "Empty", "count": 0, "device_id": 2}]
        self.page.route("**/api/backups", lambda route: route.fulfill(json=data))
        self.page.route("**/api/backups/Core", lambda route: route.fulfill(json=[latest, {**latest, "file": "prev.txt"}]))
        self.page.goto(f"{BASE_URL}/backups#search")
        self.page.locator("#cfgQ").wait_for()
        self.assertFalse(self.page.locator("#folderPanel").is_visible())
        self.page.locator('[aria-controls="folderPanel"]').click()
        self.page.locator("#bkList [data-a=view]").wait_for()
        self.assertEqual(self.page.locator("#backups h1").inner_text(), "Configuration Backups")
        self.assertIn("core.txt", self.page.locator("#bkList .row .n").inner_text())
        self.assertTrue(self.page.locator("#bkList [data-a=diff]").is_visible())
        self.assertTrue(self.page.locator("#delBk").is_visible())
        self.assertTrue(self.page.locator("#bkDlSel").is_visible())
        self.assertTrue(self.page.locator("#bkDlSel").is_disabled())
        self.assertTrue(self.page.locator('.bksel[value="Empty"]').is_disabled())
        self.page.locator("#bkAll").check()
        self.assertTrue(self.page.locator("#bkDlSel").is_enabled())
        self.assertFalse(self.page.locator('.bksel[value="Empty"]').is_checked())
        download = self.page.locator('a[href="/api/download-all"]')
        self.assertEqual(download.inner_text(), "Download latest of all (zip)")
        self.assertTrue(download.is_visible())
        self.assertEqual(self.page.get_by_role("button", name="Verify", exact=True).count(), 0)
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        self.assertTrue(self.page.locator("[data-a=delall]").is_visible())
        older = self.page.locator("#bkList [data-a=more]")
        older.click()
        self.page.locator(".older .n").wait_for()
        self.assertIn("prev.txt", self.page.locator(".older .n").inner_text())
        older.click()
        self.assertEqual(older.inner_text(), "Show older versions (1)")
        self.page.locator('[aria-controls="cfgForm"]').click()
        self.assertTrue(self.page.url.endswith("#search"))
        self.page.goto(f"{BASE_URL}/reports")
        self.page.locator(".export-menu summary").click()
        self.assertTrue(self.page.locator("#repPdf").is_visible())
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        self.page.keyboard.press("Escape")
        self.assertFalse(self.page.locator("#repPdf").is_visible())
        self.assert_no_page_errors()

    def test_viewer_can_open_full_backup_without_export_controls(self):
        self.sign_in(VIEWER_USERNAME, VIEWER_PASSWORD)
        latest = {"file": "core.txt", "size": 100, "time": "2026-01-01 12:00:00"}
        config = "hostname Core\nusername demo secret TEST-ONLY-SECRET"
        self.page.route("**/api/backups", lambda route: route.fulfill(json=[
            {"name": "Core", "count": 1, "latest": latest, "previous": ""},
        ]))
        self.page.route("**/api/backups/Core/core.txt", lambda route: route.fulfill(
            content_type="text/plain", body=config))
        self.page.goto(f"{BASE_URL}/backups")
        self.page.locator("#bkList [data-a=view]").click()
        self.page.locator("#vdlg").wait_for(state="visible")
        self.page.wait_for_function("() => document.querySelector('#vBody').textContent.includes('TEST-ONLY-SECRET')")
        self.assertEqual(self.page.locator("#vBody").inner_text(), config)
        self.assertTrue(self.page.locator("#vDl").is_hidden())
        self.assertTrue(self.page.locator("#vCopy").is_hidden())
        self.assertTrue(self.page.locator("#bkDlSel").is_hidden())
        self.assert_no_page_errors()

    def test_viewer_cannot_open_admin_settings(self):
        self.sign_in(VIEWER_USERNAME, VIEWER_PASSWORD)
        self.assertIn("r-viewer", self.page.locator("body").get_attribute("class"))
        self.assertEqual(self.page.locator("body").get_attribute("data-page"), "dashboard")
        self.assertEqual(self.page.locator("#side a[href='/settings']").count(), 0)

        response = self.page.goto(f"{BASE_URL}/settings")
        self.assertEqual(response.status, 403)
        self.assert_no_page_errors()

    def test_busy_header_and_long_notification_list_fit_small_screens(self):
        # Set the preference before navigation so the first resize cannot interrupt a login transition.
        self.page.emulate_media(reduced_motion="reduce")
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        items = [{"title": f"Device {i} offline", "detail": "Offline for 10 minutes",
                  "page": "devices", "severity": "critical"} for i in range(12)]
        self.page.route("**/api/notifications*", lambda route: route.fulfill(json={"items": items}))
        self.page.locator("#jobChipTx").evaluate("el => el.textContent = 'Retrying 1,250 devices'")
        self.page.locator("#jobChip").evaluate("el => el.hidden = false")
        header_fits = """() => {
            const controls = document.querySelectorAll('#menuBtn,#gsBtn,#jobChip,#notifMenu,#userMenu');
            let end = 0;
            return controls.length === 5 && [...controls].every(control => {
                const rect = control.getBoundingClientRect();
                if (rect.left < end || rect.right > innerWidth || !rect.width) return false;
                end = rect.right;
                return true;
            });
        }"""
        for width in (320, 390, 768, 1110, 1365):
            with self.subTest(width=width):
                self.page.set_viewport_size({"width": width, "height": 460})
                # Chromium can retain the old viewport's computed spacing for a frame after resize.
                # Wait for the responsive layout, then still enforce all original geometry checks.
                self.page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
                self.page.wait_for_function(header_fits, timeout=5000)
                self.assertGreaterEqual(self.page.locator("#gsBtn").bounding_box()["width"], 38)
                self.assertTrue(self.page.evaluate(header_fits))
        self.page.set_viewport_size({"width": 320, "height": 460})
        self.page.locator("#notifMenu summary").click()
        last = self.page.locator("#notifList .notif-it").nth(len(items) - 1)
        last.wait_for(state="attached")
        last.scroll_into_view_if_needed()
        self.assertTrue(last.evaluate("""el => {
            const bounds = el.getBoundingClientRect();
            return bounds.top >= document.querySelector('.notif-head').getBoundingClientRect().bottom
                && bounds.bottom <= innerHeight;
        }"""))
        self.assert_no_page_errors()

    def test_mobile_publisher_credit_stays_visible_and_clear_of_pagination(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        devices = [{"id": i, "name": f"Lab switch {i}", "ip": f"192.0.2.{i}",
                    "device_type": "cisco_ios", "status": "UNCHANGED"} for i in range(1, 11)]
        data = {"rows": devices, "page": 1, "pages": 2, "size": 10, "total": 19,
                "ping": {}, "counts": {"all": 19, "online": 17, "offline": 2, "failed": 2}}
        self.page.route("**/api/devices?*", lambda route: route.fulfill(json=data))
        self.page.route("**/api/ping*", lambda route: route.fulfill(json={}))
        self.page.goto(f"{BASE_URL}/devices")
        self.page.locator("#devList .menu-btn").first.wait_for()
        credit = self.page.locator("main .vault-credit")
        next_page = self.page.get_by_role("button", name="Next", exact=True).first
        for theme in ("light", "dark"):
            self.page.evaluate("(theme) => { localStorage.setItem('dbms_theme', theme); document.documentElement.dataset.theme = theme; }", theme)
            for width in (320, 360, 390, 760):
                self.page.set_viewport_size({"width": width, "height": 780})
                self.page.evaluate("window.scrollTo({top: 0, behavior: 'instant'})")
                expect(credit).to_be_in_viewport()
                # No opaque strip or invisible touch targets behind the mobile credit.
                expect(credit).to_have_css("background-color", "rgba(0, 0, 0, 0)")
                expect(credit).to_have_css("background-image", "none")
                expect(credit).to_have_css("border-top-width", "0px")
                expect(credit).to_have_css("pointer-events", "none")
                bounds = credit.bounding_box()
                self.assertAlmostEqual(bounds["y"] + bounds["height"], 780, delta=1)
                self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width)
                self.page.evaluate("window.scrollTo({top: document.documentElement.scrollHeight, behavior: 'instant'})")
                expect(credit).to_be_in_viewport()
                expect(next_page).to_be_in_viewport()
                self.assertLessEqual(next_page.bounding_box()["y"] + next_page.bounding_box()["height"], credit.bounding_box()["y"])
        self.page.set_viewport_size({"width": 1440, "height": 900})
        self.assertEqual(credit.evaluate("(el) => getComputedStyle(el).position"), "fixed")
        self.assert_no_page_errors()

    def test_mobile_menu_opens_closes_and_dashboard_has_no_horizontal_overflow(self):
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.sign_in(VIEWER_USERNAME, VIEWER_PASSWORD)
        self.assertEqual(self.page.locator("#sshCard").count(), 0)
        self.assertEqual(self.page.locator('.network-actions a[href="/devices"]').count(), 0)
        self.assertTrue(self.page.locator('.network-actions a[href="/backups#search"]').is_visible())

        menu_button = self.page.locator("#menuBtn")
        menu_button.click()
        self.assertIn("nav-open", self.page.locator("body").get_attribute("class"))
        self.assertEqual(menu_button.get_attribute("aria-expanded"), "true")

        self.page.locator("#scrim").click(position={"x": 360, "y": 400})
        self.assertNotIn("nav-open", self.page.locator("body").get_attribute("class"))
        self.assertEqual(menu_button.get_attribute("aria-expanded"), "false")
        menu_button.click()
        self.page.keyboard.press("Escape")
        self.assertNotIn("nav-open", self.page.locator("body").get_attribute("class"))
        self.assertLessEqual(
            self.page.evaluate("document.documentElement.scrollWidth"),
            self.page.evaluate("document.documentElement.clientWidth"),
        )
        self.assert_no_page_errors()


if __name__ == "__main__":
    unittest.main()
