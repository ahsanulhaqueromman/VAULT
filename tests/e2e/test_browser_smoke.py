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
        chrome=os.environ.get("VAULT_E2E_CHROME_PATH")
        cls.browser = cls.playwright.chromium.launch(**({"executable_path":chrome} if chrome else {}))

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

    def assert_pager_stays_put(self, key, *, opens_above=False):
        if not self.page.evaluate("CSS.supports('appearance','base-select')"):
            return
        picker = self.page.locator(f'.pager[data-pager="{key}"] select')
        # Measure the picker after the page's entry animation and font loading.
        picker.evaluate("""async el => {
            await document.fonts.ready;
            const animations=el.closest("main > section")?.getAnimations() || [];
            await Promise.allSettled(animations.map(a=>a.finished));
            el.scrollIntoView({block:'end',behavior:'instant'});
        }""")
        geometry = """el => [el.getBoundingClientRect().top, el.closest('.pager').offsetHeight,
            document.scrollingElement.scrollHeight, window.scrollY]"""
        before = picker.evaluate(geometry)
        picker.click()
        options = picker.locator("option")
        expect(options.first).to_be_in_viewport(ratio=1)
        expect(options.last).to_be_in_viewport(ratio=1)
        self.assertEqual(picker.evaluate(geometry), before, key)
        if opens_above:
            last = options.last.bounding_box()
            self.assertLessEqual(last["y"] + last["height"], before[0] + 1)
        self.page.keyboard.press("Escape")
        expect(options.first).not_to_be_visible()
        self.assertEqual(picker.evaluate(geometry), before, key)

    def sign_in(self, username, password):
        self.page.goto(f"{BASE_URL}/dashboard", wait_until="domcontentloaded")
        if urlparse(self.page.url).path == "/login":
            self.page.locator("#username").fill(username)
            self.page.locator("#password").fill(password)
            self.page.locator("#submitBtn").click()
            self.page.wait_for_url("**/dashboard", timeout=15000)

        self.assertEqual(self.page.locator("body").get_attribute("data-page"), "dashboard")
        self.page.locator("#dashStatus").wait_for(state="visible", timeout=20000)

    def test_user_list_keeps_keyboard_focus_and_reports_stale_refresh(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        def row(i, name):
            return {"id": i, "username": name, "role": "viewer", "active": True,
                    "online": False, "last_login": "", "last_login_ip": "", "created": ""}
        data = {"rows": [row(22, "Second"), row(33, "Third")], "fail": False}
        def reply(route):
            if data["fail"]:
                route.fulfill(status=503, json={"error": "Service unavailable"})
            else:
                route.fulfill(json=data["rows"])
        self.page.route("**/api/users", reply)
        self.page.goto(f"{BASE_URL}/users")
        button = self.page.locator("#userList .menu-btn").first
        button.wait_for()
        button.focus()
        self.page.evaluate("() => loadUsers(true)")
        expect(button).to_be_focused()
        data["rows"] = [row(11, "First"), *data["rows"]]
        self.page.evaluate("() => loadUsers(true)")
        expect(self.page.locator("#userList .menu-btn").nth(1)).to_be_focused()
        data["rows"] = [data["rows"][0], data["rows"][2]]
        self.page.evaluate("() => loadUsers(true)")
        expect(self.page.locator("#userList .menu-btn").nth(1)).to_be_focused()
        self.page.locator("#userList .menu-btn").nth(1).click()
        expect(self.page.locator("#actMenu")).to_be_visible()
        data["rows"] = [data["rows"][0], row(44, "Fourth")]
        self.page.evaluate("() => loadUsers(true)")
        expect(self.page.locator("#userList")).to_contain_text("Third")
        expect(self.page.locator("#actMenu")).to_be_visible()
        self.page.keyboard.press("Escape")
        self.page.evaluate("() => loadUsers(true)")
        expect(self.page.locator("#userList")).to_contain_text("Fourth")
        data["fail"] = True
        self.page.evaluate("() => loadUsers(true)")
        expect(self.page.locator("#userList")).to_contain_text("Fourth")
        expect(self.page.locator("#userListWarning")).to_contain_text("out of date")
        data["fail"] = False
        self.page.locator("#usersRefresh").click()
        expect(self.page.locator("#userListWarning")).to_be_hidden()
        self.assert_no_page_errors()

    def test_user_list_discards_out_of_order_responses_and_names_controls(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.goto(f"{BASE_URL}/users")
        self.page.locator("#userList .menu-btn").first.wait_for()
        self.page.evaluate("""async () => {
            const original=window.api, pending=[];
            window.api=(url, options)=>url==="/api/users"
                ? new Promise(resolve=>pending.push(resolve)):original(url, options);
            try {
                const slow=loadUsers(true), fast=loadUsers(true);
                const row=(id,username)=>({id,username,role:"viewer",active:true});
                pending[1]([row(2,"Newest")]);await fast;
                pending[0]([row(1,"Stale")]);await slow;
            } finally {window.api=original}
        }""")
        expect(self.page.locator("#userList")).to_contain_text("Newest")
        expect(self.page.locator("#userList")).not_to_contain_text("Stale")
        expect(self.page.locator("#userList .menu-btn")).to_have_accessible_name("Action for Newest")
        expect(self.page.locator("#userMenu summary")).to_have_accessible_name(
            f"{ADMIN_USERNAME[0].upper()} {ADMIN_USERNAME} Administrator Account menu")
        self.assert_no_page_errors()

    def test_active_user_session_details_are_distinct(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        data = [{"id": 1, "username": "SameAccount", "role": "viewer", "active": True,
                 "online": True, "last_login": "", "last_login_ip": "192.0.2.11",
                 "active_sessions": [{"ip": "192.0.2.11", "browser": "Chrome on Android", "last_seen": ""},
                                     {"ip": "192.0.2.11", "browser": "Firefox on Linux", "last_seen": ""}]},
                {"id": 2, "username": "Inactive", "role": "viewer", "active": True,
                 "online": False, "active_sessions": []}]
        self.page.route("**/api/users", lambda route: route.fulfill(json=data))
        self.page.goto(f"{BASE_URL}/users")
        expect(self.page.locator("#activeUserKpis .kpi strong").nth(0)).to_have_text("1")
        expect(self.page.locator("#activeUserKpis .kpi strong").nth(1)).to_have_text("2")
        self.page.locator("#activeSessionsToggle").click()
        expect(self.page.locator("#activeSessionsList tbody tr")).to_have_count(2)
        expect(self.page.locator("#activeSessionsList")).to_contain_text("Chrome on Android")
        expect(self.page.locator("#activeSessionsList")).to_contain_text("Firefox on Linux")
        expect(self.page.locator("#userList")).to_contain_text("2 sessions")
        for width in (320, 390, 1440):
            self.page.set_viewport_size({"width": width, "height": 850})
            self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        data[0]["active_sessions"].pop()
        self.page.evaluate("() => loadUsers(true)")
        expect(self.page.locator("#activeSessionsList tbody tr")).to_have_count(1)
        expect(self.page.locator("#activeUserKpis .kpi strong").nth(1)).to_have_text("1")
        self.page.locator("#activeSessionsToggle").click()
        expect(self.page.locator("#activeSessionsList")).to_be_hidden()
        self.assert_no_page_errors()

    def test_blocked_attempt_summary_displays_counts_and_keeps_filter(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        data = {"summary": {"signins_24h": 2, "failed_24h": 4, "blocked_24h": 81, "accounts_24h": 1},
                "rows": [{"id": 1, "ts": "", "account": "unknown", "result": "Blocked",
                          "ip": "192.0.2.72", "browser": "Firefox", "reason": "Temporarily blocked", "occurrences": 1},
                         {"id": 2, "ts": "", "account": "", "result": "Blocked",
                          "ip": "192.0.2.72", "browser": "", "reason": "Repeated blocked attempts grouped", "occurrences": 80}]}
        self.page.route("**/api/users/signins?*", lambda route: route.fulfill(json=data))
        self.page.goto(f"{BASE_URL}/users")
        expect(self.page.locator("#signinKpis .kpi strong").nth(2)).to_have_text("81")
        self.page.locator("#signinResult").select_option("Blocked")
        expect(self.page.locator("#signinList tbody tr")).to_have_count(2)
        expect(self.page.locator("#signinList")).to_contain_text("80 attempts")
        expect(self.page.locator("#signinList")).to_contain_text("Repeated blocked attempts grouped")
        self.assert_no_page_errors()

    def test_workspace_scroll_track_starts_below_appbar(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        for path in ("/dashboard", "/devices", "/users", "/backups", "/radius/audit"):
            self.page.goto(f"{BASE_URL}{path}")
            self.page.locator(".appbar").wait_for()
            for width in (768, 1440):
                self.page.set_viewport_size({"width": width, "height": 720})
                self.page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
                self.assertTrue(self.page.evaluate("""() => {
                    const root=document.documentElement, header=document.querySelector('.appbar');
                    const track=getComputedStyle(root,'::-webkit-scrollbar-track');
                    const gutter=getComputedStyle(root,'::-webkit-scrollbar');
                    return getComputedStyle(root).scrollbarWidth==='auto' &&
                      gutter.backgroundColor===getComputedStyle(header).backgroundColor &&
                      gutter.backgroundImage.includes('linear-gradient') &&
                      parseFloat(track.marginTop)>=header.getBoundingClientRect().height-1 &&
                      getComputedStyle(document.querySelector('main')).overflowY==='visible';
                }"""))
        self.assert_no_page_errors()

    def test_desktop_credit_does_not_flash_between_scroll_frames(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.set_viewport_size({"width": 1440, "height": 900})
        credit = self.page.locator("main .vault-credit")
        self.page.evaluate("""() => {
            const b=document.createElement('button'); b.id='credit-scroll-control';
            b.textContent='Test control'; b.style.cssText='position:fixed;right:14px;bottom:0;width:120px;height:32px;z-index:1';
            document.querySelector('main').append(b);
            window.dispatchEvent(new Event('scroll'));
        }""")
        expect(credit).to_have_css("visibility", "visible")
        # Scroll over the credit without hiding it or swallowing clicks.
        self.page.evaluate("""async () => {
            document.querySelector('#credit-scroll-control').style.bottom='100px';
            for(let i=0;i<5;i++){
                window.dispatchEvent(new Event('scroll'));
                await new Promise(resolve=>setTimeout(resolve,40));
                if(getComputedStyle(document.querySelector('main .vault-credit')).visibility!=='visible')
                    throw Error('Credit flashed during scroll');
            }
            document.querySelector('#credit-scroll-control').remove();
        }""")
        expect(credit).to_have_css("visibility", "visible")
        self.assert_no_page_errors()

    def test_empty_dashboard_role_guidance_and_desktop_credit_click_through(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        expect(self.page.locator("#dashEmptyAction")).to_be_visible()
        expect(self.page.locator("#dashEmptyAction")).to_have_attribute("href", "/devices")
        expect(self.page.locator("#chUp")).to_contain_text("No devices yet")
        credit=self.page.locator("main .vault-credit")
        for width in (768,1024,1440):
            self.page.set_viewport_size({"width":width,"height":900})
            expect(credit).to_have_css("position", "fixed")
            expect(credit).to_have_css("background-image", "none")
            expect(credit).to_have_css("background-color", "rgba(0, 0, 0, 0)")
            expect(credit).to_have_css("pointer-events", "none")
            self.assertEqual(self.page.locator("main").evaluate("el=>getComputedStyle(el).overflowY"), "visible")
            for fraction in (0,.25,.5,.75,1):
                self.page.evaluate("(f)=>window.scrollTo({top:document.documentElement.scrollHeight*f,behavior:'instant'})",fraction)
                # The page, not a separately truncated main panel, must own scroll.
                self.assertTrue(credit.evaluate("""el=>Math.abs(el.getBoundingClientRect().bottom-innerHeight)<2"""))
            self.page.evaluate("""()=>{const b=document.createElement('button');b.id='credit-test-control';b.textContent='Test control';b.style.cssText='position:fixed;right:14px;bottom:0;width:120px;height:32px;z-index:1';document.querySelector('main').append(b);}""")
            expect(credit).to_have_css("visibility","visible")
            expect(self.page.locator("#credit-test-control")).to_be_visible()
            self.page.locator("#credit-test-control").click()
            self.page.evaluate("document.querySelector('#credit-test-control').remove()")
            expect(credit).to_have_css("visibility","visible")
        self.assert_no_page_errors()

    def test_mobile_login_credit_is_compact_centered_and_transparent(self):
        self.page.emulate_media(reduced_motion="reduce")
        self.page.goto(f"{BASE_URL}/login")
        credit=self.page.locator(".vault-credit")
        for width in (320,360,390,560):
            self.page.set_viewport_size({"width":width,"height":840})
            expect(credit).to_be_visible()
            expect(credit).to_have_css("font-size","11px")
            expect(credit).to_have_css("background-image","none")
            expect(credit).to_have_css("background-color","rgba(0, 0, 0, 0)")
            expect(credit.locator("img")).to_have_css("width","38px")
            box=credit.bounding_box()
            self.assertAlmostEqual(box["x"]+box["width"]/2,width/2,delta=3)
            self.assertLessEqual(self.page.locator("footer").bounding_box()["y"]+self.page.locator("footer").bounding_box()["height"],box["y"]+1)
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"),width)
        self.assert_no_page_errors()

    def test_device_setup_hides_empty_tabs_and_supports_keyboard_selection(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        state={"fail": True}
        def respond(route):
            if state["fail"]:
                route.fulfill(status=503, json={"error": "RADIUS unavailable"})
            else:
                route.fulfill(json={"devices": [], "vendors": [], "roles": []})
        self.page.route("**/api/radius/nas", respond)
        self.page.goto(f"{BASE_URL}/radius/setup")
        expect(self.page.locator("#suBody")).to_contain_text("Could not load the device list")
        expect(self.page.locator("#suTabs")).to_be_hidden()
        self.assertEqual(self.page.get_by_role("tablist").count(),0)
        state["fail"]=False
        self.page.locator("#suBody [data-retry]").click()
        tabs=self.page.locator("#suTabs [role=tab]")
        expect(tabs.first).to_be_visible()
        expect(tabs.first).to_have_attribute("tabindex","0")
        tabs.first.focus()
        self.page.keyboard.press("ArrowRight")
        expect(tabs.nth(1)).to_be_focused()
        expect(tabs.nth(1)).to_have_attribute("aria-selected","true")
        expect(tabs.first).to_have_attribute("tabindex","-1")
        expect(self.page.locator("#suBody")).to_have_attribute("role","tabpanel")
        expect(self.page.locator("#suBody")).to_have_attribute("aria-labelledby",tabs.nth(1).get_attribute("id"))
        self.page.keyboard.press("End")
        expect(tabs.last).to_be_focused()
        self.page.keyboard.press("ArrowRight")
        expect(tabs.first).to_be_focused()
        self.assert_no_page_errors()

    def test_device_setup_snmp_does_not_require_neighbor_discovery(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.route("**/api/radius/nas", lambda route: route.fulfill(
            json={"devices": [], "vendors": [], "roles": []}))
        self.page.goto(f"{BASE_URL}/radius/setup")
        for vendor in ("cisco", "huawei", "huawei_ne", "juniper", "mikrotik"):
            self.page.locator(f'#suTabs [data-su-tab="{vendor}"]').click()
            step = self.page.locator(".su-step").filter(has_text="Read-only SNMPv2c (Inventory, Uptime & Ports)")
            expect(step).to_have_count(1)
            self.assertNotIn("lldp", step.inner_text().lower())
            self.assertIn("snmp", step.locator("pre").inner_text().lower())
        self.assert_no_page_errors()

    def test_mikrotik_setup_checks_existing_routes_before_fresh_adds(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.route("**/api/radius/nas", lambda route: route.fulfill(
            json={"devices": [], "vendors": [], "roles": []}))
        self.page.goto(f"{BASE_URL}/radius/setup")
        self.page.locator('#suTabs [data-su-tab="mikrotik"]').click()
        self.page.locator("#suServer").fill("192.0.2.10")
        inspect = self.page.locator(".su-step").filter(has_text="check existing Syslog first")
        fresh = self.page.locator(".su-step").filter(has_text="Use this block only for a fresh logging setup")
        expect(inspect).to_contain_text("reuse its rules")
        expect(inspect.locator("pre")).to_have_text(
            "/system logging action print detail\n/system logging print detail", use_inner_text=True)
        script = fresh.locator("pre").inner_text()
        first_write = script.index("/system logging action add name=vault")
        for guard in ('find where name="vault"', 'find where target=remote',
                      'get $vaultAction name', 'get $vaultAction remote',
                      'find where action="remote"'):
            self.assertLess(script.index(guard), first_write)
        self.assertIn('remote=192.0.2.10 remote-port=514', script)
        self.assertEqual(script.count('/system logging add topics=system,info action=vault'), 1)
        self.assertEqual(script.count('/system logging add topics=system,error action=vault'), 1)
        for change in ('/system logging remove', '/system logging disable', '/system logging set',
                       '/system logging action set'):
            self.assertNotIn(change, script)
        for invalid in ("<RADIUS-SERVER>", "example.test", "2001:db8::1", "192.0.2.999",
                        "0.0.0.0", "239.0.0.1", "192.0.2.10; :put 1"):
            self.page.locator("#suServer").fill(invalid)
            expect(fresh.locator("pre")).to_have_count(0)
            expect(fresh).to_contain_text("Enter the actual IPv4 address")
        self.page.locator("#suServer").fill("192.0.2.10")
        for width in (1440, 375):
            self.page.set_viewport_size({"width": width, "height": 900})
            expect(fresh.locator("pre")).to_be_visible()
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width)
        self.page.locator('#suTabs [data-su-tab="cisco"]').click()
        expect(self.page.get_by_text("Command logging: check existing Syslog first")).to_have_count(0)
        self.assert_no_page_errors()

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

    def test_blocked_signin_filter_and_summary(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)

        def history(route):
            blocked = parse_qs(urlparse(route.request.url).query).get("result") == ["Blocked"]
            row = {"ts": "2026-12-26 12:00", "account": "example", "result": "Blocked",
                   "ip": "192.0.2.2", "browser": "Test", "reason": "Temporarily blocked"}
            route.fulfill(json={"rows": [row] if blocked else [], "summary": {
                "signins_24h": 1, "accounts_24h": 1, "failed_24h": 4, "blocked_24h": 1}})

        self.page.route("**/api/users/signins*", history)
        self.page.goto(f"{BASE_URL}/users")
        expect(self.page.locator("#signinKpis")).to_contain_text("Blocked attempts")
        self.page.locator("#signinResult").select_option("Blocked")
        expect(self.page.locator("#signinList")).to_contain_text("Temporarily blocked")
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

    def test_radius_first_request_is_invalidated_by_typing(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        for directory, search in (("users", "#radQ"), ("nas", "#radNasQ")):
            calls = []

            def respond(route):
                calls.append(parse_qs(urlparse(route.request.url).query).get("q", [""])[0])
                if len(calls) == 1:
                    self.page.locator(search).fill("alice")
                route.fulfill(json=dict(users=[], levels=[], devices=[], roles=[], vendors=[],
                                        pagination=dict(total=0, unfiltered=2, page=1, pages=1, size=10)))

            with self.page.expect_request(f"**/api/radius/{directory}?*q=alice*"):
                self.page.route(f"**/api/radius/{directory}?*", respond)
                self.page.goto(f"{BASE_URL}/radius/{directory}")
            self.page.wait_for_function("radReady")
            self.assertEqual(calls, ["", "alice"])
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
        self.page.route(f"**/api/radius/{path}?*", directory)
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
        self.assert_pager_stays_put("radLogins")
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
        self.page.route("**/api/radius/commands/report?*", lambda route: route.fulfill(json={
            "sessions": [], "totals": {"sessions": 0}, "coverage": {"complete": not partial[0], "unavailable": ["RADIUS"] if partial[0] else []},
            "state": "ready", "report": 1, "page": 1, "pages": 1, "size": 10, "total": 0, "period": {"label": "today"},
        }))
        self.page.goto(f"{BASE_URL}/radius/commands")
        expect(self.page.locator("#cmdCoverage .cmd-coverage")).to_contain_text("Partial session history")
        expect(self.page.locator("#cmdFreshness")).to_contain_text("Updated")
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 361)
        partial[0] = False
        self.page.locator("#cmdRefresh").click()
        expect(self.page.locator("#cmdCoverage .cmd-coverage")).to_have_count(0)
        self.assert_no_page_errors()

    def test_session_log_requests_stable_database_pages(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        queries = []
        self.page.route("**/api/radius/commands?*", lambda route: route.fulfill(json={
            "receiver": {"seen": True, "running": True}, "sources": [{"ip": "192.0.2.10"}],
            "period": {"label": "today"},
        }))
        def report(route):
            params = parse_qs(urlparse(route.request.url).query)
            queries.append(params)
            page = int(params.get("page", ["1"])[0])
            rows = [{"key": f"session-{i}", "report_row_id": i+1, "username": f"user-{i}",
                     "device_ip": "192.0.2.10", "device": "Lab", "start": "2026-12-26 12:00:00",
                     "end": "2026-12-26 12:01:00", "last": "2026-12-26 12:01:00", "status": "closed",
                     "commands": 1, "changes": 0, "risky": 0, "duration": 60, "no": 1, "of": 1}
                    for i in range((page-1)*10, min(page*10, 25))]
            route.fulfill(json={"report": 99, "state": "ready", "page": page, "pages": 3, "size": 10,
                "total": 25, "totals": {"sessions": 25, "users": 25, "devices": 1, "commands": 25},
                "sessions": rows, "coverage": {"complete": True}, "period": {"label": "today"}})
        self.page.route("**/api/radius/commands/report?*", report)
        self.page.goto(f"{BASE_URL}/radius/commands")
        expect(self.page.locator("#cmdSessList .cmd-card")).to_have_count(10)
        expect(self.page.locator("#cmdSCount")).to_contain_text("25 sessions")
        self.assert_pager_stays_put("cmdSess")
        self.page.locator('#cmdSessList .pager button:has-text("Next")').click()
        expect(self.page.locator("#cmdSessList .pg-num")).to_have_text("Page 2 of 3")
        expect(self.page.locator("#cmdSessList")).to_contain_text("user-10")
        self.assertTrue(any(p.get("page") == ["2"] and p.get("report") == ["99"] for p in queries))
        filters = self.page.locator("#cmdSFilter")
        expect(self.page.locator("#cmdHistoryFilter")).to_be_hidden()
        expect(filters.locator("label span")).to_have_text([
            "All sessions", "With changes", "Active now", "With risky commands",
        ])
        expect(filters.get_by_role("radio", name="All sessions")).to_be_checked()
        changes = filters.get_by_role("radio", name="With changes")
        changes.check()
        expect(self.page.locator("#cmdSessList .pg-num")).to_have_text("Page 1 of 3")
        self.assertEqual(queries[-1]["filter"], ["changes"])
        with self.page.expect_response("**/api/radius/commands/report?*"):
            changes.press("ArrowRight")
        expect(filters.get_by_role("radio", name="Active now")).to_be_checked()
        self.assertEqual(queries[-1]["filter"], ["active"])
        self.assertEqual(queries[-1]["report"], ["99"])
        for width in (768, 360, 320):
            self.page.set_viewport_size({"width": width, "height": 800})
            self.assertTrue(filters.evaluate(
                "el => el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().right <= innerWidth"
            ))
        with self.page.expect_response("**/api/radius/commands/report?*"):
            filters.get_by_role("radio", name="With risky commands").check()
        self.assertEqual(queries[-1]["filter"], ["risky"])
        self.assertEqual(queries[-1]["group"], ["session"])
        expect(self.page.locator("#cmdSessHelp")).to_contain_text("marked Risky")
        with self.page.expect_response("**/api/radius/commands/report?*"):
            filters.get_by_role("radio", name="All sessions").check()
        self.assertNotIn("filter", queries[-1])
        expect(self.page.locator("#cmdCoverage .cmd-coverage")).to_have_count(0)
        self.assert_no_page_errors()

    def test_session_group_loads_commands_only_on_open(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        queries = []
        self.page.route("**/api/radius/commands?*", lambda route: route.fulfill(json={
            "receiver": {"seen": True, "running": True}, "sources": [{"ip": "192.0.2.10"}],
        }))

        def report(route):
            params = parse_qs(urlparse(route.request.url).query)
            queries.append(params)
            row = {"key": "visit", "username": "Alice", "report_row_id": 81, "device": "Core",
                   "device_ip": "192.0.2.10", "start": "2026-12-26 12:00:00", "last": "2026-12-26 12:01:00",
                   "commands": 101, "changes": 0, "duration": 60, "status": "closed"}
            data = {"state": "ready", "report": 99, "page": 1, "pages": 1, "size": 10, "total": 1,
                    "totals": {"sessions": 1, "users": 1, "devices": 1, "commands": 101}, "sessions": [row]}
            if "row" in params:
                number = int(params["page"][0])
                if "locate" in params and params.get("group") == ["command_sessions"]:
                    number = 2
                data["session"] = {**row, "event_page": number, "event_pages": 2, "event_total": 101, "event_size": 100,
                                   "events": [{"kind": "command", "ts": row["last"], "command": f"display {i}",
                                               "matched": i == 101 and params.get("group") == ["command_sessions"]}
                                              for i in (range(1, 101) if number == 1 else [101])]}
            elif params.get("group") == ["command_sessions"]:
                data["totals"].update(events=1, risky=0, failures=0)
            elif params.get("group") in (["user"], ["device"]):
                user = params["group"] == ["user"]
                data["sessions"] = []
                data["groups"] = [{"name": "Alice" if user else "Core", "key": "alice" if user else row["device_ip"],
                                   "peer_count": 1, "sessions": 1, "last": row["last"], "commands": 101, "changes": 0}]
            route.fulfill(json=data)

        self.page.route("**/api/radius/commands/report?*", report)
        self.page.goto(f"{BASE_URL}/radius/commands")
        expect(self.page.locator(".cmd-visit")).to_have_count(1)
        self.page.set_viewport_size({"width": 360, "height": 800})
        for tab, key in (("user", "alice"), ("device", "192.0.2.10")):
            self.page.locator(f'[data-cmd-tab="{tab}"]').click()
            self.page.locator(f'.cmd-group[data-kind="{tab}"] > summary').click()
            expect(self.page.locator(".cmd-group .cmd-visit")).to_have_count(1)
            self.assertEqual(queries[-1][tab], [key])
            self.assertNotIn("row", queries[-1])
            self.page.locator(".cmd-visit > summary").click()
            expect(self.page.locator(".cmd-log")).to_contain_text("display 1")
            expect(self.page.locator(".cmd-log .l")).to_have_count(100)
            self.page.get_by_role("button", name="Load more", exact=True).click()
            expect(self.page.locator(".cmd-log")).to_have_count(1)
            expect(self.page.locator(".cmd-log code")).to_have_text([f"display {i}" for i in range(1, 102)])
            expect(self.page.locator(".cmd-range")).to_contain_text("1–101 of 101")
            self.assertEqual(queries[-1]["row"], ["81"])
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 361)
        self.page.locator(".cmd-pair-history").click()
        visit = self.page.locator(".cmd-visit > summary")
        expect(self.page.locator("#cmdSCount")).to_contain_text("1 session · 1 matching command")
        expect(visit).to_contain_text("Alice")
        expect(visit).to_contain_text("Core")
        expect(self.page.locator("#cmdTabs [aria-selected=true]")).to_have_text("Sessions")
        expect(self.page.locator("#cmdSFilter")).to_be_hidden()
        expect(self.page.locator("#cmdBack")).to_be_visible()
        self.assertEqual(queries[-1]["user"], ["Alice"])
        self.assertEqual(queries[-1]["device"], ["192.0.2.10"])
        self.assertNotIn("row", queries[-1])
        visit.click()
        expect(self.page.locator(".cmd-log .selected")).to_contain_text("display 101")
        self.assertEqual(queries[-1]["locate"], ["1"])
        self.page.get_by_role("button", name="Load earlier").click()
        expect(self.page.locator(".cmd-log code")).to_have_text([f"display {i}" for i in range(1, 102)])
        expect(self.page.locator(".cmd-log .selected")).to_contain_text("display 101")
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 361)
        self.page.get_by_role("button", name="Remove device filter").click()
        expect(self.page.locator("#cmdActionScope button")).to_have_count(1)
        expect(self.page.locator("#cmdSessList")).not_to_have_attribute("aria-busy", "true")
        self.assertNotIn("device", queries[-1])
        self.assertEqual(queries[-1]["user"], ["Alice"])
        self.assertTrue(all(p.get("report") == ["99"] for p in queries[1:]))
        self.assert_no_page_errors()

    def test_session_config_mode_stands_out_and_copies_only_the_command(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.route("**/api/radius/commands?*", lambda route: route.fulfill(json={
            "receiver": {"seen": True, "running": True}, "sources": [{"ip": "192.0.2.10"}],
        }))
        stamp = "2026-12-26 12:00:00"
        events = [{"kind": kind, "command": command, "ts": stamp, "config_mode": mode} for kind, command, mode in (
            ("command", "display current-configuration", False), ("command", "system-view", True),
            ("change", "interface GE1/0/22", False), ("change", "undo shutdown", False),
            ("command", "conf t", True))]
        row = {"report_row_id": 85, "username": "Alice", "device_ip": "192.0.2.10", "device": "Core",
               "start": stamp, "last": stamp, "source_ip": "", "status": "active", "key": "visit",
               "event_count": 5, "changes": 2, "commands": 3, "latest": events[-1]}

        def report(route):
            data = {"state": "ready", "report": 99, "page": 1, "pages": 1, "size": 10, "total": 1,
                    "totals": {"sessions": 1, "users": 1, "devices": 1, "changes": 2}, "sessions": [row]}
            if "row" in parse_qs(urlparse(route.request.url).query):
                data["session"] = {**row, "events": events, "event_size": 100, "event_page": 1,
                                   "event_total": 5, "event_pages": 1}
            route.fulfill(json=data)

        self.page.route("**/api/radius/commands/report?*", report)
        self.page.goto(f"{BASE_URL}/radius/commands")
        expect(self.page.locator(".cmd-preview .cmd-type")).to_have_text("Config mode")
        self.page.locator(".cmd-visit > summary").click()
        log = self.page.locator(".cmd-log")
        expect(log.locator(".l.config-mode code")).to_have_text(["system-view", "conf t"])
        expect(log.locator(".cmd-type")).to_have_text(["view", "Config mode", "config", "remove", "Config mode"])
        for width in (1440, 768, 360, 320):
            self.page.set_viewport_size({"width": width, "height": 800})
            self.assertTrue(log.evaluate("""el => el.scrollWidth <= el.clientWidth &&
                [...el.querySelectorAll('.l.config-mode')].every(line => {
                    const badge = line.querySelector('.cmd-type').getBoundingClientRect();
                    const code = line.querySelector('code').getBoundingClientRect();
                    return badge.right <= code.left || badge.bottom <= code.top;
                })"""))
        self.page.evaluate("""() => Object.defineProperty(navigator, 'clipboard', {
            value: {writeText: async text => {window.copiedCommand = text}}
        }) && true""")
        log.locator(".l.config-mode .cmd-copy").first.click()
        self.assertEqual(self.page.evaluate("window.copiedCommand"), "system-view")
        self.assert_no_page_errors()

    def test_session_modes_are_distinct_from_views_and_do_not_overflow(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.route("**/api/radius/commands?*", lambda r: r.fulfill(json={
            "receiver": {"seen": True, "running": True}, "sources": []
        }))
        stamp = "2026-12-28 13:36:30"
        events = [{"kind": "command", "ts": stamp, "command": command, "mode_action": mode}
                  for command, mode in (("display interface description", None), ("system-view", "config-entry"),
                                        ("quit", "mode-exit"), ("quit", "mode-exit"))]
        row = {"report_row_id": 85, "username": "Alice", "device_ip": "192.0.2.10", "device": "Core",
               "start": stamp, "last": stamp, "status": "active", "key": "visit",
               "event_count": 4, "changes": 0, "commands": 4, "mode_commands": 3, "latest": events[-1]}
        def report(route):
            params = parse_qs(urlparse(route.request.url).query)
            data = {"state": "ready", "report": 99, "page": 1, "pages": 1, "size": 10, "total": 1,
                    "totals": {"sessions": 1, "users": 1, "devices": 1, "changes": 0, "commands": 4,
                               "mode_commands": 3}, "sessions": [row]}
            if "row" in params:
                mode = params.get("filter", [""])[0]
                data["session"] = {**row, "events": [{**e, "matched": mode == "mode" and bool(e["mode_action"])}
                                                    for e in events], "event_size": 100,
                                   "event_page": 1, "event_total": 4, "event_pages": 1}
            route.fulfill(json=data)
        self.page.route("**/api/radius/commands/report?*", report)
        self.page.goto(f"{BASE_URL}/radius/commands")
        expect(self.page.locator(".cmd-preview .cmd-type")).to_have_text("Mode exit")
        expect(self.page.locator(".cmd-work")).to_have_text("1 view · 3 mode")
        expect(self.page.locator(".cmd-visit .pill")).to_have_text("Active")
        self.page.locator(".cmd-visit > summary").click()
        log = self.page.locator(".cmd-log")
        expect(log.locator(".cmd-type")).to_have_text(["view", "Config mode", "Mode exit", "Mode exit"])
        expect(log.locator(".l.mode-exit code")).to_have_text(["quit", "quit"])
        expect(log.locator(".cmd-copy")).to_have_count(4)
        preview = os.environ.get("VAULT_SESSION_MODE_PREVIEW")
        for width in (1440, 768, 375, 320):
            self.page.set_viewport_size({"width": width, "height": 900})
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width)
            self.assertTrue(log.evaluate("""el=>el.scrollWidth<=el.clientWidth &&
                [...el.querySelectorAll('.l.config-mode,.l.mode-exit')].every(line=>{
                    const badge=line.querySelector('.cmd-type').getBoundingClientRect();
                    const code=line.querySelector('code').getBoundingClientRect();
                    return badge.right<=code.left || badge.bottom<=code.top;
                })"""))
            if preview and width in (1440, 375):
                self.page.locator(".cmd-card.cmd-visit").scroll_into_view_if_needed()
                self.page.screenshot(path=f"{preview}-{width}.png")
        self.page.locator(".cmd-pair-history").click()
        expect(self.page.locator("#cmdSessList")).not_to_have_attribute("aria-busy", "true")
        self.page.locator("#cmdHistoryFilter").select_option("mode")
        expect(self.page.locator("#cmdSessList")).not_to_have_attribute("aria-busy", "true")
        self.page.locator(".cmd-visit > summary").click()
        expect(log.locator(".l.selected")).to_have_count(3)
        expect(log.locator(".l:not(.selected) code")).to_have_text("display interface description")
        self.assert_no_page_errors()

    def test_session_success_badges_hidden_only_in_interactive_views(self):
        self.sign_in(ADMIN_USERNAME,ADMIN_PASSWORD)
        self.page.route("**/api/radius/commands?*",lambda route:route.fulfill(json={"receiver":{"seen":True,"running":True},"sources":[]}))
        stamp="2026-12-26 12:00:00"
        events=[{"kind":"change","ts":stamp,"command":command,"result":result,"failed":failed,"config_mode":mode}
                for command,result,failed,mode in (
                    ("system-view","Success",False,True),("interface GE1/0/1","OK",False,False),
                    ("undo shutdown","Fail",True,False),("display interface brief","Error",True,False),
                    ("display version","Rejected",True,False),("description Campus","Success with warning",False,False),
                    ("display clock","Unknown",False,False),("display users","Not reported",False,False),
                    ("display logbuffer","",False,False),("failed command","",True,False),("return","Succeeded",False,False))]
        row={"report_row_id":85,"username":"Alice","device_ip":"192.0.2.10","device":"Core",
             "start":stamp,"last":stamp,"status":"active","key":"visit","event_count":11,"changes":5,"commands":6,
             "failures":4,"latest":events[-1]}
        def report(route):
            params=parse_qs(urlparse(route.request.url).query)
            data={"state":"ready","report":99,"page":1,"pages":1,"size":10,"total":1,
                  "totals":{"sessions":1,"users":1,"devices":1,"changes":5,"failures":4},"sessions":[row]}
            if "row" in params:
                data["session"]={**row,"events":events,"event_size":100,"event_page":1,"event_total":11,"event_pages":1}
            elif params.get("group") in (["device"],["user"]):
                user=params["group"]==["user"]
                data["groups"]=[{"key":"alice" if user else row["device_ip"],"name":"Alice" if user else "Core",
                                 "peer_count":1,"sessions":1,"last":stamp,"commands":2,"changes":5,"failures":3}]
                data["sessions"]=[]
            route.fulfill(json=data)
        self.page.route("**/api/radius/commands/report?*",report)
        self.page.goto(f"{BASE_URL}/radius/commands")
        for tab in ("session","device","user"):
            if tab!="session":
                self.page.locator(f'[data-cmd-tab="{tab}"]').click()
                self.page.locator(f'.cmd-group[data-kind="{tab}"] > summary').click()
            card=self.page.locator(".cmd-visit")
            expect(card.locator(".cmd-preview code")).to_have_text("return")
            expect(card.locator(".cmd-preview .cmd-outcome")).to_have_count(0)
            card.locator("summary").first.click()
            log=card.locator(".cmd-log")
            expect(log.locator("code")).to_have_text([e["command"] for e in events])
            expect(log.locator(".cmd-outcome")).to_have_text(["Fail","Error","Rejected","Success with warning","Failed"])
            expect(log.locator(".cmd-outcome.failed")).to_have_count(4)
            expect(log.locator(".cmd-type.config-mode")).to_have_text("Config mode")
            expect(log.locator(".cmd-copy")).to_have_count(11)
            self.page.set_viewport_size({"width":320,"height":850})
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"),320)
            self.assertTrue(log.evaluate("el=>el.scrollWidth<=el.clientWidth"))
        row["latest"]=events[2]
        self.page.locator('[data-cmd-tab="session"]').click()
        expect(self.page.locator(".cmd-preview .cmd-outcome.failed")).to_have_text("Fail")
        expect(self.page.locator(".cmd-preview code")).to_have_text("undo shutdown")
        self.assert_no_page_errors()

    def test_session_command_history_preserves_duplicate_lines_and_exact_copy(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.route("**/api/radius/commands?*", lambda route: route.fulfill(json={
            "receiver": {"seen": True, "running": True}, "sources": [{"ip": "192.0.2.10"}],
        }))
        stamp = "2026-12-26 12:00:00"
        commands = [f"/interface set ether{i} disabled=yes" for i in (5, 5, 6, 6)]
        commands.append("description <campus>  " + "x" * 480)
        events = [{"kind": "change", "ts": stamp, "command": c, "result": ""} for c in commands]
        row = {"report_row_id": 85, "username": "Alice", "device_ip": "192.0.2.10", "device": "Core",
               "start": stamp, "last": stamp, "login_seen": False, "source_ip": "", "status": "active",
               "key": "visit", "event_count": 5, "changes": 5, "commands": 0, "latest": events[-1]}

        def report(route):
            params = parse_qs(urlparse(route.request.url).query)
            data = {"state": "ready", "report": 99, "page": 1, "pages": 1, "size": 10, "total": 1,
                    "totals": {"sessions": 1, "users": 1, "devices": 1, "changes": 5}, "sessions": [row]}
            if "row" in params:
                data["session"] = {**row, "events": events, "event_size": 100, "event_page": 1,
                                   "event_total": 5, "event_pages": 1}
            elif params.get("group") == ["command_sessions"]:
                data["totals"].update(events=5, risky=0, failures=0)
            route.fulfill(json=data)

        self.page.route("**/api/radius/commands/report?*", report)
        self.page.goto(f"{BASE_URL}/radius/commands")
        expect(self.page.locator("#cmdTabs [role=tab]")).to_have_text(["Sessions", "By Device", "By User"])
        changes = self.page.get_by_role("radio", name="With changes")
        with self.page.expect_response("**/api/radius/commands/report?*"):
            changes.check()
        expect(self.page.locator("#cmdSessList")).not_to_have_attribute("aria-busy", "true")
        summary = self.page.locator(".cmd-visit > summary")
        expect(summary).to_contain_text("First action")
        expect(summary).not_to_contain_text("not recorded", ignore_case=True)
        expect(summary).not_to_contain_text("Not reported")
        summary.click()
        expect(self.page.locator(".cmd-log")).to_have_count(1)
        expect(self.page.locator(".cmd-log .l")).to_have_count(5)
        expect(self.page.locator(".cmd-log .cmd-terminal").first).to_have_css("background-color", "rgba(0, 0, 0, 0)")
        self.assertEqual(self.page.locator(".cmd-log code").all_text_contents(), commands)
        expect(self.page.locator(".cmd-context")).to_contain_text("No login event")
        expect(self.page.locator(".cmd-context")).to_contain_text("Source IP unavailable")
        expect(self.page.locator(".cmd-note")).to_contain_text("no command outcomes")
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.page.evaluate("""() => Object.defineProperty(navigator, 'clipboard', {
            value: {writeText: async text => {window.copiedCommand = text}}
        }) && true""")
        self.page.locator(".cmd-log .cmd-copy").last.click()
        self.assertEqual(self.page.evaluate("window.copiedCommand"), commands[-1])
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        self.page.locator(".cmd-pair-history").click()
        expect(self.page.locator("#cmdSCount")).to_contain_text("1 session · 5 matching commands")
        expect(self.page.locator(".cmd-visit")).to_have_count(1)
        expect(self.page.locator(".cmd-action")).to_have_count(0)
        summary.click()
        self.page.locator(".cmd-log .cmd-copy").first.click()
        self.assertEqual(self.page.evaluate("window.copiedCommand"), commands[0])
        self.page.locator("#cmdBack").click()
        expect(changes).to_be_checked()
        expect(changes).to_be_focused()
        expect(self.page.locator("#cmdSCount")).to_have_text("1 session")
        expect(self.page.locator(".cmd-visit")).to_have_count(1)
        self.assert_no_page_errors()

    def test_daily_schedule_omits_cleared_interval_and_monthly_dates(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.goto(f"{BASE_URL}/settings")
        save = self.page.locator(".settings-save")
        expect(save).to_be_enabled()
        mode = self.page.locator('[name="sched_mode"]')
        mode.select_option("semimonthly")
        selected = self.page.locator('#schedDatePicker [aria-pressed="true"]')
        for _ in range(selected.count()):
            selected.first.click()
        mode.select_option("interval")
        self.page.locator('[name="sched_every"]').fill("")
        mode.select_option("daily")
        # Capture the submission without changing this server's actual schedule.
        self.page.route("**/api/settings", lambda route: route.fulfill(json={"ok": True})
                        if route.request.method == "PUT" else route.continue_())
        with self.page.expect_request(lambda r: r.method == "PUT" and r.url.endswith("/api/settings")) as sent:
            save.click()
        data = sent.value.post_data_json
        self.assertEqual(data["sched_mode"], "daily")
        self.assertNotIn("sched_every", data)
        self.assertNotIn("sched_days", data)
        self.assert_no_page_errors()

    def test_monthly_schedule_dates_fit_without_overlapping(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.goto(f"{BASE_URL}/settings")
        expect(self.page.locator(".settings-save")).to_be_enabled()
        self.page.locator('[name="sched_mode"]').select_option("semimonthly")
        grid = self.page.locator("#schedDatePicker")
        expect(grid.locator("button")).to_have_count(31)
        for width in (320, 360, 390, 400, 401, 414, 768, 1440):
            with self.subTest(width=width):
                self.page.set_viewport_size({"width": width, "height": 840})
                # Viewport change and page-entry animation settle asynchronously.
                # Retry the same strict predicate instead of observing one transient frame.
                self.page.wait_for_function("""() => {
                    const grid = document.querySelector('#schedDatePicker');
                    if (!grid || grid.children.length !== 31) return false;
                    const box = grid.getBoundingClientRect();
                    const dates = Array.from(grid.children, el => el.getBoundingClientRect());
                    return document.documentElement.scrollWidth <= window.innerWidth &&
                        dates.every((r, i) => r.width >= 40 && r.height >= 40 &&
                        r.left >= box.left && r.right <= box.right &&
                        dates.slice(0, i).every(prev => prev.bottom <= r.top || prev.right <= r.left));
                }""", timeout=2500)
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

    def test_dashboard_dad_counts_and_filtered_links(self):
        counts = {"all": 19, "risk": 14, "coverage":{"devices":5,"total":5}}
        self.page.route("**/api/snmp/duplicate-counts?*", lambda route: route.fulfill(json=counts))
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        expect(self.page.locator("#dashDadRisk strong")).to_have_text("14")
        expect(self.page.locator("#dashDadAll strong")).to_have_text("19")
        expect(self.page.locator(".network-head #dashDad")).to_have_count(0)
        expect(self.page.locator("#kpis .network-stat")).to_have_count(5)
        expect(self.page.locator("#dashDad .stat-gauge")).to_have_text("74%")
        expect(self.page.locator("#dashDad .stat-note")).to_have_text("High Risk / All")
        counts.update(all=4, risk=0)
        self.page.locator("#dashRefresh").click()
        expect(self.page.locator("#dashDadRisk strong")).to_have_text("0")
        expect(self.page.locator("#dashDadAll strong")).to_have_text("4")
        expect(self.page.locator("#dashDad .stat-gauge")).to_have_text("0%")
        expect(self.page.locator("#dashDad")).to_have_class("network-stat dad healthy")
        counts.update(state="pending", all=None, risk=None)
        self.page.locator("#dashRefresh").click()
        expect(self.page.locator("#dashDad small")).to_have_text("Updating counts")
        expect(self.page.locator("#dashDadRisk strong")).to_have_text("—")
        expect(self.page.locator("#dashDad")).to_have_class("network-stat dad pending")
        counts.pop("state")
        counts.update(all=0, risk=0, coverage={"devices":0,"total":5})
        self.page.locator("#dashRefresh").click()
        expect(self.page.locator("#dashDadRisk strong")).to_have_text("—")
        expect(self.page.locator("#dashDad small")).to_have_text("No current IP readings")
        expect(self.page.locator("#dashDad")).not_to_have_class("network-stat dad healthy")
        counts.update(coverage={"devices":2,"total":5})
        self.page.locator("#dashRefresh").click()
        expect(self.page.locator("#dashDadRisk strong")).to_have_text("0")
        expect(self.page.locator("#dashDad small")).to_have_text("2 of 5 devices checked")
        expect(self.page.locator("#dashDad")).to_have_class("network-stat dad pending")
        counts.update(all=4, risk=0, coverage={"devices":5,"total":5})
        self.page.locator("#dashRefresh").click()
        expect(self.page.locator("#dashDadAll strong")).to_have_text("4")
        for tier, link in (("risk", "#dashDadRisk"), ("all", "#dashDadAll")):
            if tier == "all":
                self.page.set_viewport_size({"width": 320, "height": 840})
                self.page.goto(f"{BASE_URL}/dashboard")
                expect(self.page.locator("#dashDadAll strong")).to_have_text("4")
                self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 320)
            with self.page.expect_request(lambda r: "/api/snmp/duplicate-ips?" in r.url) as request:
                self.page.locator(link).click()
            self.assertEqual(urlparse(self.page.url).path, "/ip-search")
            self.assertEqual(parse_qs(urlparse(request.value.url).query)["tier"], [tier])
            if tier == "risk":
                expect(self.page.locator("#sdSummary")).to_contain_text("High Risk")
                self.page.locator('[data-sd-tier="all"]').click()
                self.assertNotIn("tier", parse_qs(urlparse(self.page.url).query))
            expect(self.page.locator('[data-sd-tier="all"]')).to_have_attribute("aria-pressed", "true")
            expect(self.page.locator("#snmpDupTitle")).to_be_in_viewport()
        self.page.goto(f"{BASE_URL}/dashboard")
        self.page.locator("#dashDad .dad-label").click()
        expect(self.page.locator("#ipSearchQ")).to_be_in_viewport()
        self.assert_no_page_errors()

    def test_dashboard_ip_search_shortcut_opens_tools_page(self):
        self.sign_in(ADMIN_USERNAME,ADMIN_PASSWORD)
        shortcut=self.page.locator("#dashIpSearch")
        expect(shortcut).to_have_attribute("href","/ip-search")
        expect(self.page.locator('.network-actions a[href="/backups#search"] + #dashIpSearch')).to_be_visible()
        self.page.set_viewport_size({"width":320,"height":840})
        expect(shortcut).to_be_visible()
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
        shortcut.click()
        expect(self.page.locator("#ipSearchQ")).to_be_visible()
        self.assertTrue(self.page.url.endswith("/ip-search"))
        expect(self.page.locator("#cfgForm")).to_be_hidden()
        expect(self.page.locator('a[data-tab="ip-search"]')).to_have_attribute("aria-current","page")
        expect(self.page.locator("#pageGroup")).to_have_text("Tools")
        expect(self.page.locator("#ip-search h1")).to_have_text("IP & DAD Search")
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

    def test_inventory_menu_stays_inside_a_short_landscape_viewport(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        devices = [{"id": i, "name": f"Core {i}", "ip": f"192.0.2.{i}", "port": 22,
                    "device_type": "cisco_ios"} for i in range(1, 11)]
        data = {"rows": devices, "page": 1, "pages": 1, "size": 10, "total": 10, "ping": {},
                "counts": {"all": 10, "online": 0, "offline": 0, "failed": 0}}
        self.page.route("**/api/devices?*", lambda route: route.fulfill(json=data))
        self.page.route("**/api/ping*", lambda route: route.fulfill(json={}))
        self.page.set_viewport_size({"width": 667, "height": 320})
        self.page.goto(f"{BASE_URL}/devices")
        button = self.page.locator("#devList .menu-btn").first
        button.evaluate("el => el.scrollIntoView({block:'center', behavior:'instant'})")
        button.click()
        menu = self.page.locator("#rowMenu")
        expect(menu.locator('[data-do="pin"]')).to_be_in_viewport(ratio=1)
        expect(menu.locator('[data-do="del"]')).to_be_in_viewport(ratio=1)
        self.page.keyboard.press("Escape")
        expect(button).to_be_focused()
        self.assert_no_page_errors()

    def test_failed_log_filter_disables_stale_csv_until_success(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        data = {"fail": False}

        def logs(route):
            if data["fail"]:
                route.fulfill(status=503, json={"error": "Unavailable"})
                return
            status = parse_qs(urlparse(route.request.url).query)["status"][0]
            route.fulfill(json=[{"name": "Core", "ip": "192.0.2.1", "ts": "2026-01-01 00:00:00",
                                 "status": "FAILED" if status == "FAILED" else "SUCCESS"}])

        def log_response(route):
            params = parse_qs(urlparse(route.request.url).query)
            if params.get("format") == ["csv"]:
                return route.fulfill(body="status\n" + params["status"][0], content_type="text/csv",
                                     headers={"Content-Disposition": "attachment; filename=logs.csv"})
            return logs(route)

        self.page.route("**/api/logs?*", log_response)
        self.page.route("**/api/logs/summary?*", lambda route: route.fulfill(json={"total": 1}))
        self.page.goto(f"{BASE_URL}/logs")
        export = self.page.locator("#logExport")
        expect(export).to_be_enabled()
        data["fail"] = True
        self.page.select_option("#logStatus", "FAILED")
        expect(self.page.locator("#logList")).to_contain_text("Could not load")
        expect(export).to_be_disabled()
        expect(self.page.locator("#logResultCount")).to_be_empty()
        data["fail"] = False
        self.page.click("#logRefresh")
        with self.page.expect_download() as downloaded:
            export.click()
        csv = downloaded.value.path().read_text(encoding="utf-8-sig")
        self.assertIn("FAILED", csv)
        self.assertNotIn("SUCCESS", csv)
        self.assert_no_page_errors()

    def test_tree_uses_the_latest_snapshot_selected_by_storage(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.goto(f"{BASE_URL}/backups")
        files = [{"name": name, "file": name, "size": 42, "time": "2026-12-28 00:00:00"}
                 for name in ("Core_20261228_000000_2.txt", "Core_20261228_000000.txt")]
        tree = {"device": "Core", "latest_file": files[0]["file"], "years": [
            {"year": "2026", "months": [{"month_number": 12, "days": [
                {"day": "28", "date": "2026-12-28", "files": files}]}]}]}
        latest = self.page.evaluate("""async tree => {
            const box=document.createElement('div');
            await renderDeviceTree(tree,box);
            return box.querySelector('[data-latest-file] [data-a="view"]').dataset.f;
        }""", tree)
        self.assertEqual(latest, files[0]["file"])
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
        expect(self.page.locator("#cfm")).to_be_visible()
        expect(self.page.locator("#cfmTyT")).to_have_text("Type PAUSE to confirm")
        expect(self.page.locator("#cfmYes")).to_be_disabled()
        self.page.locator("#cfmTy").fill("RESUME")
        expect(self.page.locator("#cfmYes")).to_be_disabled()
        self.assertEqual(attempts, [])
        self.page.locator("#cfmNo").click()
        expect(self.page.locator("#cfm")).to_be_hidden()
        self.assertEqual(attempts, [])
        menu_button.click()
        action.click()
        self.page.locator("#cfmTy").fill("PAUSE")
        expect(self.page.locator("#cfmYes")).to_be_enabled()
        self.page.locator("#cfmYes").click()
        expect(self.page.locator("#devList td.st")).to_have_text("Paused")
        self.assertEqual(attempts, [{"enabled": False}])
        self.page.set_viewport_size({"width": 360, "height": 780})
        menu_button.click()
        expect(action).to_have_text("Resume backups")
        action.click()
        expect(self.page.locator("#cfmTyT")).to_have_text("Type RESUME to confirm")
        expect(self.page.locator("#cfmYes")).to_be_disabled()
        self.page.locator("#cfmTy").fill("PAUSE")
        expect(self.page.locator("#cfmYes")).to_be_disabled()
        self.assertEqual(attempts, [{"enabled": False}])
        self.page.locator("#cfmTy").fill("RESUME")
        expect(self.page.locator("#cfmYes")).to_be_enabled()
        self.page.locator("#cfmYes").click()
        expect(self.page.locator("#devList td.st")).not_to_have_text("Paused")
        self.assertEqual(attempts, [{"enabled": False}, {"enabled": True}])
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        self.assert_no_page_errors()

    def test_device_without_owned_folder_never_requests_a_folder_by_name(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        requests = []
        self.page.route("**/api/backups/*", lambda r: (requests.append(r.request.url), r.fulfill(json=[])))
        self.page.route("**/api/snmp/devices/1", lambda r: r.fulfill(json={"enabled": False}))
        self.page.route("**/api/backup-tree/1", lambda r: r.fulfill(json={"device": None, "years": []}))
        device = {"id": 1, "ip": "192.0.2.2", "device_type": "cisco_ios"}
        self.page.route("**/api/devices/1", lambda r: r.fulfill(json=device))
        for name in ("Switch", ""):
            device["name"] = name
            self.page.goto(f"{BASE_URL}/devices/1")
            expect(self.page.locator("#dpGroup")).to_contain_text("No configuration backup saved yet")
            expect(self.page.locator("#dpDelAll")).to_be_hidden()
            self.assertEqual(requests, [])
        self.assert_no_page_errors()

    def test_rack_editor_keeps_occupied_slots_across_filter_reload(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        sites = []

        def reply(route):
            args = parse_qs(urlparse(route.request.url).query)
            if "site" in args:
                sites.append(args["site"][0])
            site = "New" if len(sites) > 1 else "Old"
            racks = [dict(id=i, name=f"R{i}", site=site, u_height=42, items=[],
                          stats={"item_count": 0}) for i in (1, 2)]
            data = dict(racks=racks, sites=[dict(site=site, items=1)], groups={}, devices=[],
                        categories={"switch": dict(label="Switch", default_u=1, default_ports=24)},
                        summary=dict(items=1, racks=2, linked_units=0, network_compute=1, importable=0))
            if args:
                data["pagination"] = dict(page=1, pages=1, size=10, total=0)
            else:
                racks[1]["items"] = [dict(id=9, face="both", start_u=42, u_size=1)]
                data = racks[int(urlparse(route.request.url).path.split("/")[-1]) - 1]
            route.fulfill(json=data)

        self.page.route("**/api/racks**", reply)
        self.page.goto(f"{BASE_URL}/racks/equipment")
        expect(self.page.locator("#rkMountBtn")).to_be_enabled()
        # Hold the filtered response until the selected cabinet has reached the editor.
        self.page.evaluate("""() => {
            const original=api;
            api=(path,...args)=>path.startsWith('/api/racks?') && path.includes("site=")
                ? new Promise(resolve=>{window.release=()=>resolve(original(path,...args))})
                : original(path,...args);
            $("#rkEqSite").value="Old";
            $("#rkEqSite").dispatchEvent(new Event("change"));
            $("#rkMountBtn").click();
            window.finishFilter=()=>{api=original;window.release()};
        }""")
        expect(self.page.locator("#rackItemDlg")).to_be_visible()
        self.page.evaluate("window.finishFilter()")
        expect(self.page.locator("#rkEqSite")).to_contain_text("New")
        self.assertEqual(sites, ["all", "Old", "all"])
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.assertTrue(self.page.locator("#rackItemDlg").evaluate("el=>el.scrollWidth<=el.clientWidth"))
        self.page.locator("#rkItemRack").select_option("2")
        expect(self.page.locator('#rkItemFrm [name="start_u"]')).to_have_value("41")
        self.assert_no_page_errors()

    def test_backup_selection_can_recover_when_a_selected_folder_disappears(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        requests = []
        available = ["Core", "Edge", "Branch"]

        def folders(route):
            query = parse_qs(urlparse(route.request.url).query)
            names = [name for name in available if query.get("q", [""])[0] in name]
            if query.get("names") == ["1"]:
                return route.fulfill(json={"names": names})
            rows = [dict(name=name, count=1, latest=dict(file="backup.txt", size=500,
                         time="2026-01-01 12:00:00")) for name in names]
            route.fulfill(json=dict(rows=rows, pagination=dict(total=len(rows), unfiltered=len(available),
                                                                page=1, pages=1, size=10)))

        def download(route):
            requests.append(route.request.post_data_json["names"])
            route.fulfill(status=409, json={"error": "A selected backup folder is unavailable."})

        self.page.route("**/api/backups?*", folders)
        self.page.route("**/api/backups/download", download)
        self.page.goto(f"{BASE_URL}/backups")
        self.page.locator('.bksel[value="Core"]').check()
        self.page.locator('.bksel[value="Edge"]').check()
        self.page.locator("#bkSearch").fill("Branch")
        expect(self.page.locator(".bksel")).to_have_count(1)
        expect(self.page.locator("#bkCount")).to_have_text("2 selected")
        available.remove("Core")
        self.page.locator("#bkDlSel").click()
        expect(self.page.locator("#bkCount")).to_have_text("1 selected")
        self.assertEqual(requests, [["Core", "Edge"]])
        self.assertEqual(self.page.evaluate("[...selBk]"), ["Edge"])
        self.page.locator("#bkSearchClear").click()
        expect(self.page.locator('.bksel[value="Edge"]')).to_be_checked()
        self.page.locator("#bkSearch").fill("unmatched")
        expect(self.page.locator(".bksel")).to_have_count(0)
        self.page.get_by_role("button", name="Clear selection").click()
        expect(self.page.locator("#bkCount")).to_be_empty()
        expect(self.page.locator("#bkDlSel")).to_be_disabled()
        expect(self.page.locator("#bkDelSel")).to_be_disabled()
        self.assertEqual(requests, [["Core", "Edge"]])
        self.assert_no_page_errors()

    def test_backup_selection_respects_pending_queries_and_manual_changes(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        row = {"name": "Core", "count": 1,
               "latest": {"file": "core.txt", "size": 500, "time": "2026-01-01 12:00:00"}}
        self.page.route("**/api/backups?*", lambda route: route.fulfill(json={
            "rows": [row], "pagination": {"pages": 2, "page": 1, "total": 12, "size": 10, "unfiltered": 12},
        }))
        self.page.goto(f"{BASE_URL}/backups")
        self.page.locator(".bksel").wait_for()
        self.assert_pager_stays_put("backups")
        result = self.page.evaluate("""async () => {
            const original=api, all=$("#bkAll"), core=$(".bksel");
            try {
                let release;
                api=()=>new Promise(resolve=>{release=resolve});
                core.click();
                all.click();
                core.click();
                release({names:["Core","Edge"]});
                await Promise.resolve();
                const selected=[...selBk];
                all.click();
                $("#bkClearSelection").click();
                release({names:["Core","Edge"]});
                await Promise.resolve();
                const cleared=[...selBk];
                $(".bksel").click();
                bkPage.pages=1;
                $("#bkSearch").value="Other";
                $("#bkSearch").dispatchEvent(new Event("input"));
                all.click();
                return [selected,cleared,all.disabled,[...selBk]];
            } finally {api=original}
        }""")
        self.assertEqual(result, [["Edge"], [], True, ["Core"]])
        self.assert_no_page_errors()

    def test_report_exports_use_one_snapshot_and_wait_for_filters(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.goto(f"{BASE_URL}/reports")
        self.page.locator("#repRange b").first.wait_for()
        result = self.page.evaluate("""async () => {
            const original=api;
            try {
                repData.summary={...repData.summary,devices:13,changed:0,added:11};
                repData.devices=[];
                renderReport();
                const message=$("#repList").textContent;
                repData.pagination={pages:2};
                api=async()=>({...repData,from:"2025-01-01",to:"2025-01-31",
                    summary:{...repData.summary,added:12,changed:1},
                    devices:[{device:"Core",changes:1,added:12,removed:0,timeline:[]}]});
                await $("#repPdf").onclick();
                const pdf=new DOMParser().parseFromString(repPdfHtml,"text/html");
                repData.pagination={pages:1};
                $("#repQ").value="";
                $("#repQ").dispatchEvent(new Event("input"));
                return [message,pdf.title,pdf.querySelector(".kpis .add").textContent,
                        pdf.querySelector("tbody .add").textContent,
                        !repData && $("#repPdf").disabled && $("#repExport").disabled];
            } finally {api=original}
        }""")
        self.assertIn("None of the 13 devices changed", result[0])
        self.assertIn("2025-01-01 to 2025-01-31", result[1])
        self.assertEqual(result[2:], ["+12", "+12", True])
        self.assert_no_page_errors()

    def test_only_latest_report_request_can_replace_the_results(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.goto(f"{BASE_URL}/reports")
        self.page.locator("#repRange b").first.wait_for()
        result = self.page.evaluate("""async () => {
            const original=api;
            try {
                for (const fail of [false,true]) {
                    let resolve,reject;
                    const old=new Promise((ok,err)=>{resolve=ok;reject=err});
                    const current={...repData,from:"2025-02-01",to:"2025-02-28"};
                    api=path=>path.includes("from=2025-01")?old:Promise.resolve(current);
                    const choose=month=>{for(const id of ["#repFrom","#repTo"])setMonth($(id),month)};
                    choose("2025-01");
                    const first=loadReport();
                    choose("2025-02");
                    await loadReport();
                    if(fail)reject(new Error("stale"));else resolve({...current,from:"2025-01-01"});
                    await first;
                    if(repData!==current)return false;
                }
                return true;
            } finally {api=original}
        }""")
        self.assertTrue(result)
        expect(self.page.locator("#repRange")).to_contain_text("Feb 2025")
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
        expect(self.page.locator("#cfmTyT")).to_have_text("Type PAUSE to confirm")
        expect(self.page.locator("#cfmYes")).to_be_disabled()
        self.page.locator("#cfmNo").click()
        expect(button).to_have_text("Pause backups")
        self.assertTrue(device["backup_enabled"])
        button.click()
        self.page.locator("#cfmTy").fill("PAUSE")
        self.page.locator("#cfmYes").click()
        expect(button).to_have_text("Resume backups")
        expect(self.page.locator("#dpBackupPaused")).to_be_visible()
        expect(self.page.locator("#dpGroup")).to_contain_text("1 saved version")
        self.page.locator("#dpTabBtnSnmp").click()
        expect(self.page.locator("#dpTabSnmp")).to_be_visible()
        button.click()
        expect(self.page.locator("#cfmTyT")).to_have_text("Type RESUME to confirm")
        expect(self.page.locator("#cfmYes")).to_be_disabled()
        self.page.locator("#cfmTy").fill("RESUME")
        self.page.locator("#cfmYes").click()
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

    def open_live_ports(self, ports, snmp=None, neighbors=()):
        from dataclasses import fields
        from domain.snmp.entities import InterfaceRow
        from domain.snmp.live_pages import query_interfaces
        from presentation.snmp.serializers import interface_json
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        rows=[]
        allowed={f.name for f in fields(InterfaceRow)}
        for i, port in enumerate(ports,1):
            defaults=dict(index=i,name="",descr="",alias="",if_type=0,admin_status="unknown",
                          oper_status="unknown",speed_mbps=0,mtu=0,mac="",in_errors=0,out_errors=0,
                          in_discards=0,out_discards=0,is_physical=False)
            defaults.update({k:v for k,v in port.items() if k in allowed})
            rows.append(InterfaceRow(**defaults))
        physical=[p for p in rows if p.is_physical]
        fixtures = {
            "/api/devices/1": {"id": 1, "name": "Core", "ip": "192.0.2.1", "device_type": "cisco_ios"},
            "/api/backup-tree/1": {"device": "Core", "years": []},
            "/api/backups/Core": [],
            "/api/snmp/devices/1": {"enabled": True, "effective_profile_name": "test", "last_status": "OK",
                                    **(snmp or {})},
        }
        self._live_requests=[]
        self._live_fixture_expired=False
        def serve_fixture(route):
            route.fulfill(json=fixtures[urlparse(route.request.url).path])
        def serve_paged(route):
            q={k:v[0] for k,v in parse_qs(urlparse(route.request.url).query,keep_blank_values=True).items()}
            self._live_requests.append(q)
            if q.get("paged")!="1":
                route.fulfill(status=400,json={"error":"Expected paged snapshot request"}); return
            if "snapshot" in q and self._live_fixture_expired:
                route.fulfill(status=409,json={"error":"SNMP snapshot expired; click Refresh live"}); return
            result=query_interfaces(rows,page=q.get("page",1),size=q.get("size",10),filter_key=q.get("filter","all"),
                                    query=q.get("q",""),sort=q.get("sort",""),direction=q.get("dir","asc"))
            response={k:v for k,v in result.items() if k!="rows"}
            response.update(snapshot="synthetic-fixture",cached="snapshot" in q,polled_at=None,
                            port_count=len(physical),ports_up=sum(p.oper_status=="up" for p in physical))
            neighbor_page = int(q.get("neighbor_page", 1))
            response.update(neighbor_page=neighbor_page, neighbor_total=len(neighbors),
                            neighbor_pages=max(1, (len(neighbors)+24)//25),
                            neighbors=neighbors[(neighbor_page-1)*25:neighbor_page*25])
            response["interfaces"]=[{**interface_json(r["row"]),"depth":r["depth"],"context":r["context"]} for r in result["rows"]]
            route.fulfill(json=response)
        for path in fixtures:
            self.page.route(f"**{path}", serve_fixture)
        self.page.route("**/api/snmp/devices/1/live?*",serve_paged)
        self.page.goto(f"{BASE_URL}/devices/1#snmp")
        result=self.page.locator("#snmpIfTableWrap tbody tr")
        result.first.wait_for()
        return result

    def test_device_down_since_and_snmp_only_recovery(self):
        state = dict(enabled=True, effective_profile_name="test", model_name="ASR1002",
                     last_poll_at="2026-12-31 16:08:00", uptime_text="13h 4m",
                     last_status="FAILED", last_error="SNMP timeout",
                     outage=dict(source="ping", since="2026-12-29 13:04:00", seconds=183840))
        self.open_live_ports([dict(name="Eth1", is_physical=True, oper_status="up")], state)
        panel = self.page.locator(".snmp-card-panel")
        expect(panel.locator(".snmp-since")).to_contain_text("29 Dec 2026, 01:04 PM BDT")
        expect(panel.locator(".snmp-outage")).to_contain_text("Device down")
        expect(panel.locator(".snmp-elapsed")).to_have_text("Down for 2 days 3h 4m")
        expect(panel.locator(".snmp-since .snmp-total-hours")).to_have_text("Down for 51 hours 4 min")
        expect(panel.locator(".snmp-meta-strip")).to_contain_text("31 Dec 2026, 04:08 PM")
        for width in (1024, 390, 320):
            self.page.set_viewport_size({"width":width, "height":860})
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width)
            self.assertTrue(panel.locator(".snmp-since b").evaluate("e=>e.scrollWidth<=e.clientWidth"))
        self.page.route("**/api/snmp/devices/1", lambda route: route.fulfill(json=state))
        state["outage"] = dict(source="snmp", since="2026-12-31 16:08:00", seconds=60)
        self.page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(panel.locator(".snmp-elapsed")).to_have_text("Failing for 1m")
        expect(panel.locator(".snmp-total-hours")).to_have_text("Failing for 1 min")
        expect(panel.locator(".snmp-outage")).not_to_contain_text("Device down")
        state.update(outage=None, last_status="OK", last_error="")
        self.page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(panel.locator(".snmp-outage")).to_have_count(0)
        expect(panel.locator(".snmp-since")).to_have_count(0)
        self.assertEqual(len(self._live_requests), 1)
        self.assert_no_page_errors()

    def test_snmp_counters_vlan_and_neighbor_panels_are_removed(self):
        self.open_live_ports([dict(name="Eth1", is_physical=True, oper_status="up",
                                   in_errors=0, out_errors=None, in_discards=7, out_discards=1,
                                   pvid=10, tagged_vlans=[20, 25], untagged_vlans=[10])],
                             neighbors=[dict(local_port="Eth1", protocol="LLDP", remote_device=f"<switch-{i}>",
                                             remote_port="Port2") for i in range(26)])
        self.page.set_viewport_size({"width": 360, "height": 850})
        expect(self.page.locator("#snmpIfTableWrap tbody tr")).to_have_count(1)
        expect(self.page.locator("#snmpIfTableWrap")).to_contain_text("Eth1")
        expect(self.page.locator("#snmpCounters, #snmpNeighbors, #snmpLiveExtras")).to_have_count(0)
        expect(self.page.locator("body")).not_to_contain_text("Port counters & VLANs")
        expect(self.page.locator("body")).not_to_contain_text("LLDP / CDP neighbors")
        self.assertTrue(all("neighbor_page" not in q for q in self._live_requests))
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 360)
        self.assert_no_page_errors()

    def test_snmp_partial_module_and_psu_status(self):
        self.open_live_ports([{"name": "Gi1", "is_physical": True, "oper_status": "unknown"}], {
            "slot_total": 1, "slot_on": 1,
            "slot_detail": "0/RSP0/CPU0 (Active): OK, 0/RSP1/CPU0 (Standby): UNKNOWN",
            "psu_total": 1, "psu_on": 1, "psu_detail": "PS1: ON, PS2: SLEEP",
        })
        panel = self.page.locator(".snmp-slots-panel")
        expect(panel.locator(".role-standby")).to_contain_text("UNKNOWN")
        expect(panel.locator(".is-down")).to_have_count(0)
        expect(panel).to_contain_text("Partial status")
        expect(panel.locator(".snmp-slots-count")).to_have_text("1 OK / 1 verified")
        expect(panel.locator(".snmp-unverified")).to_have_text("1 unverified")
        tile = self.page.locator(".snmp-health-tile.is-psu")
        expect(tile).to_contain_text("SLEEP")
        expect(tile).not_to_contain_text("All ON")
        expect(tile.locator(".snmp-unverified")).to_have_text("1 unverified")
        expect(self.page.locator(".snmp-metric-ports .is-down")).to_have_text("0")
        for width in (1440, 768, 375, 320):
            self.page.set_viewport_size({"width": width, "height": 900})
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width)
        self.assert_no_page_errors()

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
        self.assert_pager_stays_put("snmpPorts")
        table.get_by_role("button", name="Next").click()
        expect(table.locator(".pg-num")).to_have_text("Page 2 of 2")
        heading = table.locator('[data-sort="interface"]')
        heading.click()
        expect(heading).to_have_attribute("aria-sort","ascending")
        self.assertEqual(rows.locator("td:first-child b").all_text_contents(),
                         [f"Gi0/0/{i}" for i in range(1, 11)])
        self.page.keyboard.press("Enter")
        expect(heading).to_have_attribute("aria-sort","descending")
        self.assertEqual(first.inner_text(), "Gi0/0/12")
        self.page.set_viewport_size({"width": 320, "height": 720})
        for key, low, high in (("description", 3, 2), ("speed", 2, 4), ("tx", 3, 2), ("rx", 4, 3)):
            control = table.locator(f'[data-sort="{key}"]')
            control.click()
            expect(first).to_have_text(f"Gi0/0/{low}")
            control.click()
            expect(first).to_have_text(f"Gi0/0/{high}")
        self.page.locator('[data-if-flt="optical"]').click()
        expect(rows.locator("td:first-child b")).to_have_text(["Gi0/0/3", "Gi0/0/4", "Gi0/0/2"])
        self.page.locator("#snmpIfQ").fill("Core")
        self.page.locator("[data-snmp-live-fresh]").click()
        expect(rows.locator("td:first-child b")).to_have_text(["Gi0/0/3", "Gi0/0/2"])
        self.assert_no_page_errors()

    def test_snmp_port_display_preserves_reported_name_and_unavailable_speed(self):
        ports = [
            {"index": 1, "name": "CustomLAG42", "name_source": "IF-MIB ifName",
             "descr": "Port-channel42", "alias": "Actual alias", "if_type": 161,
             "is_physical": False, "speed_mbps": 0},
            {"index": 2, "name": "xe-0/0/1.si.25", "name_source": "IF-MIB ifName",
             "descr": "Reported description", "alias": "", "is_physical": False},
            {"index": 3, "name": "Ethernet3", "name_source": "IF-MIB ifDescr",
             "descr": "Ethernet3", "speed_mbps": 1000, "is_physical": True},
            {"index": 4, "name": "ifIndex 4", "name_source": "IF-MIB ifIndex (name unavailable)",
             "descr": "", "alias": "", "speed_mbps": 0, "is_physical": True},
        ]
        rows = self.open_live_ports(ports)
        expect(rows.locator("td:first-child b")).to_have_text(
            ["CustomLAG42", "xe-0/0/1.si.25", "Ethernet3", "ifIndex 4"])
        expect(rows.nth(0).locator("td:nth-child(2)")).to_have_text("Actual alias")
        expect(rows.nth(0).locator("td:first-child")).to_have_attribute(
            "title", "IF-MIB ifName: CustomLAG42; IF-MIB ifDescr: Port-channel42; IF-MIB ifAlias: Actual alias")
        expect(rows.nth(0).locator("td:nth-child(4)")).to_have_text("-")
        expect(rows.nth(2).locator("td:nth-child(4)")).to_have_text("1 Gbps")
        expect(rows.nth(3).locator("td:nth-child(4)")).to_have_attribute("title", "IF-MIB bandwidth unavailable")
        expect(rows.nth(3).locator("td:first-child")).to_have_attribute(
            "title", "IF-MIB ifIndex (name unavailable): ifIndex 4")
        self.assert_no_page_errors()

    def test_cli_hierarchy_compact_table_and_independent_evidence(self):
        def row(name, idx, physical, kind, **kw):
            return dict(name=name, index=idx, is_physical=physical, if_type=kind, admin_status="up",
                        oper_status="up", **kw)
        source="Synthetic fixture: independent vendor states"
        def known(status="up", protocol="up"):
            return dict(link_status=status, link_status_source=source+" PHY",
                        protocol_status=protocol, protocol_status_source=source+" protocol")
        def parent(idx, relation):
            return dict(parent_index=idx, parent_relation=relation, parent_source="IF-MIB ifStackStatus")
        ports=[
            row("Eth-Trunk100",10,False,161,alias="Aggregation uplink",**known()),
            row("100GE0/1/50",12,True,6,speed_mbps=40000,alias="Member B",**known(),**parent(10,"member")),
            row("100GE0/1/49",11,True,6,speed_mbps=40000,alias="Member A",tx_power_dbm=-1.5,rx_power_dbm=-7.1,**known(),**parent(10,"member")),
            row("25GE0/1/41",20,True,6,speed_mbps=25000,alias="Campus uplink",**known("up","down")),
            row("25GE0/1/41.1764",26,False,53,**known(),**parent(20,"subinterface")),
            row("25GE0/1/41.1235",21,False,53,alias="Academic VLAN",**known(),**parent(20,"subinterface")),
            dict(row("25GE0/1/41.1246",22,False,53,**known("down","down"),**parent(20,"subinterface")),admin_status="down",oper_status="down"),
            row("25GE0/1/41.1762",24,False,53,**known(),**parent(20,"subinterface")),
            row("25GE0/1/41.1761",23,False,53,**known(),**parent(20,"subinterface")),
            row("Po20",30,False,161,alias="Distribution LAG",**known()),
            row("Po20.3503",34,False,53,**known(),**parent(30,"subinterface")),
            row("Po20.3500",31,False,53,**known(),**parent(30,"subinterface")),
            row("Po20.3502",33,False,53,**known(),**parent(30,"subinterface")),
            row("Po20.3501",32,False,53,**known(),**parent(30,"subinterface")),
            row("Vlan20",40,False,136,alias="Independent SVI"),
            dict(row("Eth9",50,True,6,alias="SNMP-only fallback"),oper_status="down"),
            row("Po20.9999",51,False,53,alias="No observed parent"),
        ]
        rows=self.open_live_ports(ports,{"model_name":"Synthetic campus router (preview only)"})
        table=self.page.locator("#snmpIfTableWrap")
        expect(table.locator("thead th")).to_have_count(5)
        table.get_by_label("Rows per page").select_option("50")
        expected=["Eth-Trunk100","100GE0/1/49","100GE0/1/50","25GE0/1/41","25GE0/1/41.1235","25GE0/1/41.1246",
                  "25GE0/1/41.1761","25GE0/1/41.1762","25GE0/1/41.1764","Po20","Po20.3500","Po20.3501",
                  "Po20.3502","Po20.3503","Vlan20","Eth9","Po20.9999"]
        expect(rows.locator("td:first-child b")).to_have_text(expected)
        self.assertEqual(table.locator("thead th").count(),5)
        expect(table.get_by_role("columnheader",name="Protocol",exact=True)).to_have_count(0)
        expect(rows.nth(3).locator("td:nth-child(3)")).to_have_text("Up")
        expect(rows.nth(3).locator("td:nth-child(4)")).to_have_text("25 Gbps")
        expect(rows.nth(5).locator("td:nth-child(3)")).to_have_text("Admin Down")
        expect(rows.nth(15).locator("td:nth-child(3)")).to_have_text("Down")
        for idx in [1,2,4,5,6,7,8,10,11,12,13]:
            expect(rows.nth(idx)).to_have_attribute("data-depth","1")
        for idx in [0,3,9,14,15,16]:
            expect(rows.nth(idx)).to_have_attribute("data-depth","0")
        self.assertEqual(self.page.locator('[data-if-flt="lag"],[data-if-flt="svi"]').count(),0)
        self.page.locator("#snmpIfQ").fill("3502")
        expect(rows.locator("td:first-child b")).to_have_text(["Po20","Po20.3502"])
        expect(rows.first).to_have_attribute("data-context","true")
        expect(table.locator(".pg-info")).to_contain_text("of 1")
        self.page.locator("#snmpIfQ").fill("")
        expect(rows).to_have_count(17)
        table.get_by_label("Rows per page").select_option("10")
        expect(table.locator(".pg-num")).to_have_text("Page 1 of 2")
        table.get_by_role("button", name="Next").click()
        expect(rows.locator("td:first-child b")).to_have_text(["Po20","Po20.3500","Po20.3501","Po20.3502","Po20.3503","Vlan20","Eth9","Po20.9999"])
        expect(rows.first).to_have_attribute("data-context","true")
        expect(table.locator(".pg-info")).to_contain_text("of 17")
        table.get_by_label("Rows per page").select_option("50")
        expect(rows).to_have_count(17)
        self.assertTrue(all("snapshot" in q and "fresh" not in q for q in self._live_requests[1:]))
        self.assertFalse("snapshot" in self._live_requests[0])
        if os.environ.get("PREVIEW_DESKTOP"):
            self.page.set_viewport_size({"width":1600,"height":1200})
            self.page.locator(".snmp-ports-card").scroll_into_view_if_needed()
            self.page.screenshot(path=os.environ["PREVIEW_DESKTOP"])
        self.page.emulate_media(reduced_motion="reduce")
        self.page.set_viewport_size({"width":390,"height":844})
        self.page.wait_for_timeout(350)
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        if os.environ.get("PREVIEW_MOBILE"):
            self.page.locator(".snmp-ports-card").evaluate("e => e.scrollIntoView({block:'start',behavior:'instant'})")
            self.page.wait_for_timeout(250)
            self.page.screenshot(path=os.environ["PREVIEW_MOBILE"],animations="disabled")
        self._live_fixture_expired=True
        table.get_by_label("Rows per page").select_option("10")
        expect(self.page.locator("#snmpPageMsg")).to_contain_text("snapshot expired")
        self.assertTrue(all("snapshot" in q and "fresh" not in q for q in self._live_requests[1:]))
        self.assert_no_page_errors()

    def test_device_port_status_uses_admin_and_oper_without_protocol_column(self):
        states = [("up", "up"), ("up", "down"), ("down", "down"), ("up", "unknown"),
                  ("up", "testing"), ("up", "dormant"), ("up", "notPresent"), ("up", "lowerLayerDown")]
        ports = [{"name": f"Gi0/0/{i}", "admin_status": admin, "oper_status": oper, "is_physical": True}
                 for i, (admin, oper) in enumerate(states)]
        ports.append({"name": "Vlan1", "admin_status": "up", "oper_status": "down", "is_physical": False})
        rows = self.open_live_ports(ports)
        self.assertEqual(self.page.locator("#dpTabBtnSnmp > span").first.inner_text(), "Hardware & Ports")
        self.assertEqual(self.page.locator(".snmp-card-panel .snmp-title .snmp-pill").inner_text(), "OK")
        self.assertEqual(rows.count(), len(ports))
        expect(rows.locator("td:nth-child(3)")).to_have_text(
            ["Up","Down","Admin Down","Unknown","Testing","Dormant","Not Present","Down","Down"])
        expect(self.page.locator("#snmpIfTableWrap thead th")).to_have_count(5)
        expect(self.page.locator('#snmpIfTableWrap [data-sort="protocol"]')).to_have_count(0)
        expect(rows.nth(0).locator("td:nth-child(3) span").first).to_have_attribute(
            "title","IF-MIB ifOperStatus: up; IF-MIB ifAdminStatus: up")
        expect(rows.nth(2).locator("td:nth-child(3) span").first).to_have_attribute(
            "title","Reported administrative shutdown; IF-MIB ifOperStatus: down; IF-MIB ifAdminStatus: down")
        expect(self.page.get_by_text("Unknown Status:", exact=False)).to_have_count(0)
        for direction, label in (("ascending","Admin Down"),("descending","Up")):
            heading=self.page.locator('#snmpIfTableWrap [data-sort="status"]')
            heading.click()
            expect(heading).to_have_attribute("aria-sort",direction)
            expect(rows.first.locator("td:nth-child(3)")).to_have_text(label)
        cells = rows.locator("td:nth-child(3)")
        self.assertEqual(cells.evaluate_all("cells => cells.map(c => c.title)"), [""] * len(ports))
        self.page.set_viewport_size({"width": 320, "height": 700})
        self.page.locator("[data-snmp-jump]").click()
        self.assertTrue(self.page.locator(".snmp-ports-card").evaluate("e => e === document.activeElement"))
        for column in (1, 3):
            heading = self.page.locator(f"#snmpIfTableWrap th:nth-child({column})").bounding_box()
            cell = rows.first.locator(f"td:nth-child({column})").bounding_box()
            self.assertAlmostEqual(heading["x"], cell["x"], delta=1)
        self.assertEqual(self.page.locator('[data-if-flt="disabled"]').count(), 0)
        self.assertEqual(self.page.locator('[data-if-flt="down"]').inner_text(), "Down (2)")
        self.assertIn("1 Up / 2 Down / 5 Other", self.page.locator(".snmp-ports-card .snmp-title").inner_text())
        for key, expected in [("up", ["Up"]), ("down", ["Down", "Down"]),
                              ("other", ["Admin Down", "Unknown", "Testing", "Dormant", "Not Present"])]:
            chip = self.page.locator(f'[data-if-flt="{key}"]')
            chip.click()
            expect(chip).to_have_attribute("aria-pressed","true")
            expect(rows).to_have_count(len(expected))
            self.assertCountEqual(rows.locator("td:nth-child(3)").all_text_contents(), expected)
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        self.assert_no_page_errors()

    def test_snmp_mobile_heading_and_icon_stay_together_at_large_text(self):
        self.open_live_ports([{"name":"Eth1","is_physical":True,"oper_status":"up",
                               "speed_mbps":1000}],{"model_name":"Synthetic test router"})
        title=self.page.locator(".snmp-ports-card .snmp-title")
        heading=title.locator("h3")
        expect(heading).to_have_text("Live Port Status (IF-MIB)")
        self.page.set_viewport_size({"width":1440,"height":900})
        self.assertIn(title.evaluate("e=>getComputedStyle(e).display"),("flex","inline-flex"))
        measure="""e=>{
            const h=e.querySelector('h3'), icon=e.querySelector('.snmp-head-ic'),
                  badge=e.querySelector('.snmp-pill'),svg=icon.querySelector('svg');
            const r=x=>x.getBoundingClientRect().toJSON(), range=document.createRange();
            range.selectNodeContents(h);
            return {title:r(e),heading:r(h),icon:r(icon),badge:r(badge),svg:r(svg),
              textRects:Array.from(range.getClientRects(),x=>x.toJSON()),
              viewport:innerWidth,documentWidth:document.documentElement.scrollWidth,
              titleWidth:e.clientWidth,titleScroll:e.scrollWidth,
              badgeWidth:badge.clientWidth,badgeScroll:badge.scrollWidth,
              layout:getComputedStyle(e).display};
        }"""
        def within(rect,parent):
            self.assertGreaterEqual(rect["left"],parent["left"]-1)
            self.assertLessEqual(rect["right"],parent["right"]+1)
            self.assertGreaterEqual(rect["top"],parent["top"]-1)
            self.assertLessEqual(rect["bottom"],parent["bottom"]+1)
        for font in (16,20,32):
            enlarged=self.page.add_style_tag(content=
                f"#devpage .snmp-ports-card h3{{font-size:{font}px!important}}")
            for width in (280,320,375):
                self.page.set_viewport_size({"width":width,"height":900})
                m=title.evaluate(measure)
                self.assertEqual(m["layout"],"grid")
                self.assertLessEqual(m["documentWidth"],m["viewport"])
                self.assertLessEqual(m["titleScroll"],m["titleWidth"]+1)
                self.assertLessEqual(m["badgeScroll"],m["badgeWidth"]+1)
                within(m["icon"],m["title"])
                within(m["heading"],m["title"])
                within(m["badge"],m["title"])
                within(m["svg"],m["icon"])
                for rect in m["textRects"]:
                    within(rect,m["heading"])
                self.assertLessEqual(m["icon"]["right"],m["heading"]["left"]+1)
                self.assertGreater(min(m["icon"]["bottom"],m["heading"]["bottom"]),
                                   max(m["icon"]["top"],m["heading"]["top"]))
                self.assertGreaterEqual(m["badge"]["top"],max(m["icon"]["bottom"],m["heading"]["bottom"])-1)
            enlarged.evaluate("e=>e.remove()")
        self.page.set_viewport_size({"width":1440,"height":900})
        self.assertIn(title.evaluate("e=>getComputedStyle(e).display"),("flex","inline-flex"))
        expect(heading).to_have_text("Live Port Status (IF-MIB)")
        self.assert_no_page_errors()

    def test_status_only_preserves_independent_link_and_admin_priority(self):
        ports = [
            {"name":"Eth1","oper_status":"down","is_physical":True,
             "link_status":"up","link_status_source":"Vendor PHY object",
             "protocol_status":"down","protocol_status_source":"Vendor line protocol object"},
            {"name":"Eth2","oper_status":"up","is_physical":True,
             "protocol_status":"up","protocol_status_source":"IF-MIB ifOperStatus"},
            {"name":"Eth3","oper_status":"down","is_physical":True,
             "link_status":"up","link_status_source":"Vendor same object",
             "protocol_status":"up","protocol_status_source":"Vendor same object"},
            {"name":"Eth4","oper_status":"up","is_physical":True,
             "protocol_status":"down","protocol_status_source":"Vendor line protocol object"},
            {"name":"Eth5","oper_status":"up","admin_status":"down","is_physical":True,
             "link_status":"up","link_status_source":"Vendor PHY object",
             "protocol_status":"up","protocol_status_source":"Vendor line protocol object"},
        ]
        rows=self.open_live_ports(ports)
        expect(rows.locator("td:nth-child(3)")).to_have_text(["Up"]*4+["Admin Down"])
        expect(self.page.locator("#snmpIfTableWrap thead th")).to_have_count(5)
        expect(self.page.locator('#snmpIfTableWrap [data-sort="protocol"]')).to_have_count(0)
        expect(rows.nth(0).locator("td:nth-child(3) span").first).to_have_attribute(
            "title","Vendor PHY object: up; IF-MIB ifOperStatus: down; IF-MIB ifAdminStatus: unknown")
        expect(self.page.locator('[data-if-flt="up"]')).to_have_text("Up (4)")
        expect(self.page.locator('[data-if-flt="down"]')).to_have_text("Down (0)")
        expect(rows.nth(4).locator("td:nth-child(3) span").first).to_have_attribute(
            "title","Reported administrative shutdown; Vendor PHY object: up; IF-MIB ifOperStatus: up; IF-MIB ifAdminStatus: down")
        self.assert_no_page_errors()

    def test_live_port_refresh_keeps_last_table_and_rejects_invalid_scope(self):
        rows=self.open_live_ports([{"name":"Eth-Trunk10","is_physical":False,"oper_status":"up"},
                                   {"name":"25GE0/1/1","is_physical":True,"oper_status":"down",
                                    "speed_mbps":25000,"tx_power_dbm":-1.1,"rx_power_dbm":-5.7}])
        self.assertEqual(self._live_requests[0].get("prefer_cached"),"1")
        held=[]
        def refresh(route):
            if "fresh=1" in route.request.url:
                held.append(route)
            else:
                route.fallback()
        self.page.route("**/api/snmp/devices/1/live?*",refresh)
        self.page.locator("[data-snmp-live-fresh]").click()
        expect(self.page.locator("#snmpPageMsg")).to_contain_text("Showing previous snapshot")
        expect(rows).to_have_count(2)
        expect(self.page.locator("[data-snmp-live-fresh]")).to_be_disabled()
        expect(self.page.locator("#snmpIfTableWrap")).to_have_attribute("aria-busy","true")
        self.assertEqual(len(held),1)
        held.pop().fulfill(status=503,json={"error":"SNMP timeout"})
        expect(self.page.locator("#snmpPageMsg")).to_contain_text("Refresh failed")
        expect(rows).to_have_count(2)
        self.page.set_viewport_size({"width":320,"height":850})
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"),320)
        self.page.locator("[data-snmp-live-fresh]").click()
        expect(self.page.locator("#snmpPageMsg")).to_contain_text("Refreshing from device")
        self.assertEqual(len(held),1)
        held.pop().fulfill(status=409,json={"error":"SNMP configuration changed"})
        expect(self.page.locator(".snmp-ports-card [role=alert]")).to_contain_text("configuration changed")
        expect(rows).to_have_count(0)
        self.assert_no_page_errors()

    def test_snmp_visible_speed_optics_and_status_preserve_snapshot(self):
        ports=[{"name":"Eth1","is_physical":True,"oper_status":"up","speed_mbps":1000,
                "tx_power_dbm":-1.5,"rx_power_dbm":-6.0},
               {"name":"Eth2","is_physical":True,"oper_status":"down","speed_mbps":100}]
        rows=self.open_live_ports(ports)
        table=self.page.locator("#snmpIfTableWrap")
        expect(table.locator("thead th")).to_have_count(5)
        expect(table.locator('[data-sort="speed"]')).to_have_text("Link Speed")
        expect(table.get_by_role("columnheader",name="Protocol",exact=True)).to_have_count(0)
        expect(self.page.locator("[data-snmp-port-details]")).to_have_count(0)
        expect(rows.nth(0).locator("td:nth-child(4)")).to_have_text("1 Gbps")
        expect(rows.nth(0).locator("td:nth-child(5)")).to_contain_text("-1.50 dBm")
        self.page.set_viewport_size({"width":320,"height":850})
        expect(rows.nth(1).locator("td:nth-child(5)")).to_be_visible()
        expect(rows.nth(1).locator("td:nth-child(5)")).to_have_text("—")
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"),320)
        self.page.set_viewport_size({"width":1440,"height":900})
        original=len(self._live_requests)
        table.locator('[data-sort="speed"]').click()
        expect(rows.locator("td:first-child b")).to_have_text(["Eth2","Eth1"])
        self.assertEqual(len(self._live_requests),original+1)
        self.page.locator('[data-if-flt="optical"]').click()
        expect(rows.locator("td:first-child b")).to_have_text(["Eth1"])
        expect(table.locator("thead th")).to_have_count(5)
        self.assertTrue(all("snapshot" in q and "fresh" not in q for q in self._live_requests[1:]))
        self.page.set_viewport_size({"width":320,"height":850})
        expect(table.locator("thead th")).to_have_count(5)
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"),320)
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
        for width in (320, 360, 390, 430):
            self.page.set_viewport_size({"width": width, "height": 780})
            for button in ("#runSel", "#delSel", "#clrSel"):
                box = self.page.locator(button).bounding_box()
                self.assertGreaterEqual(box["height"], 44)
                self.assertLess(box["width"], 150)
            self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
            self.assertLessEqual(self.page.locator("#selBar").bounding_box()["height"], 106)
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
        self.page.route("**/api/backups?*", lambda route: route.fulfill(json=data))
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

    def test_dad_unverified_duplicate_is_separate_from_live_counts(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        report = dict(total=0, priority=0, minutes=20, page=1, pages=1, size=10,
                      coverage=dict(devices=1, total=2, addresses=1, pending_possible=True), groups=[])

        def respond(route):
            data = report
            if "tier=pending" in route.request.url:
                data = {**report, "total": 1, "groups": [dict(address="192.0.2.9", context="blue",
                    last_seen="2026-01-01T12:00:00Z",
                    members=[dict(device="Edge-1", device_ip="192.0.2.1", interface="Gi0/1")])]}
            route.fulfill(json=data)

        self.page.route("**/api/snmp/ip-refresh", lambda r: r.fulfill(json={"status": "idle"}))
        self.page.route("**/api/snmp/duplicate-ips?*", respond)
        self.page.goto(f"{BASE_URL}/ip-search")
        expect(self.page.locator("#sdPending")).to_contain_text("Verification pending")
        expect(self.page.locator("#sdPending")).to_contain_text("Edge-1")
        expect(self.page.locator("#sdSummary")).to_contain_text("0 duplicate IPs")
        self.page.locator('[data-sd-tier="other"]').click()
        expect(self.page.locator("#sdPending")).to_have_count(0)
        self.assert_no_page_errors()

    def test_dad_new_filter_clears_previous_results_and_pager_while_pending(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        pending = []
        report = dict(total=11, priority=0, minutes=20, page=1, pages=2, size=10,
                      coverage=dict(devices=2, total=2, addresses=22),
                      groups=[dict(address="192.0.2.1", members=[], count=2, up=0)])

        def respond(route):
            if "subnet=" in route.request.url:
                pending.append(route)
            else:
                route.fulfill(json=report)

        self.page.route("**/api/snmp/duplicate-ips?*", respond)
        self.page.goto(f"{BASE_URL}/ip-search")
        results = self.page.locator("#sdResults")
        expect(results.locator("[data-pg='2']")).to_be_enabled()
        self.page.locator("#sdSubnet").fill("198.51.100.0/24")
        with self.page.expect_request("**/api/snmp/duplicate-ips?*subnet=*"):
            self.page.locator("#sdSubnet").press("Enter")
        expect(results).to_have_attribute("aria-busy", "true")
        expect(results).to_be_empty()
        expect(self.page.locator("#sdSummary")).to_have_text("Checking duplicate IPs…")
        expect(self.page.locator('[data-sd-tier="all"]')).to_have_text("All")
        self.assertEqual(len(pending), 1)
        self.assertIn("page=1", pending[0].request.url)
        pending[0].fulfill(json={**report, "total":0, "groups":[], "pages":1})
        expect(results).to_contain_text("No duplicate IPs")
        expect(results).not_to_have_attribute("inert", "")
        self.assert_no_page_errors()

    def test_dad_ignore_restore_and_snmp_interface_filter(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        ignored = []
        when = "2026-12-28T04:30:00Z"
        members = [dict(device=f"Edge {i}", device_id=i, device_ip=f"192.0.2.{i}",
                        interface="Gi0/1", state="up", polled_at=when) for i in (1, 2)]
        group = dict(address="10.1.1.1", context="office", members=members, up=2, count=2, up_agents=2)
        def report(route):
            args = parse_qs(urlparse(route.request.url).query)
            tier = args["tier"][0]
            if tier == "ignored":
                groups = [{**group, "ignore_id": 9, "ignored_at": when}] if ignored else []
            else:
                groups = [] if ignored else [group]
            route.fulfill(json=dict(groups=groups, total=len(groups), priority=len(groups), minutes=35,
                                    page=1, pages=1, coverage=dict(devices=2, total=2, addresses=2)))
        def change(route):
            data = route.request.post_data_json
            if data["action"] == "ignore":
                ignored.append(data)
            else:
                self.assertEqual(data["id"], 9)
                ignored.clear()
            route.fulfill(json={"ok": True})
        def search(route):
            payload = route.request.post_data_json
            self.assertFalse(payload["include_config"])
            row = dict(members[0], kind="interface", address="10.1.1.1", prefix_length=24)
            route.fulfill(json=dict(query=payload["q"], count=1, rows=[row], devices=1, size=10, page=1,
                                    pages=1, coverage=dict(total=2), counts=dict(all=1, interface=1, configured=0)))
        self.page.route("**/api/snmp/duplicate-ips?*", report)
        self.page.route("**/api/snmp/duplicate-ips", change)
        self.page.route("**/api/snmp/ip-search", search)
        self.page.goto(f"{BASE_URL}/ip-search")
        self.page.locator("#ipSearchQ").fill("10.1.1.1")
        self.page.locator("#ipSearchGo").click()
        interfaces = self.page.get_by_role("button", name="Interfaces 1", exact=True)
        interfaces.click()
        expect(interfaces).to_have_attribute("aria-pressed", "true")
        expect(self.page.locator(".snmp-results tbody .ip-location")).to_contain_text("SNMP")
        expect(self.page.locator(".snmp-results tbody")).to_contain_text("Gi0/1")
        self.page.locator("#sdSubnet").fill("10.1.1.0/24")
        self.page.locator("#sdSubnet").press("Enter")
        expect(self.page.locator("#sdSummary")).to_contain_text("10.1.1.0/24")
        self.page.locator("#sdResults [data-sd-action]").click()
        self.page.locator("#cfmYes").click()
        expect(self.page.locator("#sdResults")).to_contain_text("No duplicate IPs")
        self.assertEqual(ignored[0], dict(action="ignore", address="10.1.1.1", devices=[1, 2],
                                          context="office", tier="all"))
        self.page.locator('[data-sd-tier="ignored"]').click()
        expect(self.page.locator("#sdResults")).to_contain_text("Ignored since")
        self.page.locator("#sdResults [data-sd-action]").click()
        self.page.locator("#cfmYes").click()
        expect(self.page.locator("#sdResults")).to_contain_text("No saved entries")
        self.page.locator('[data-sd-tier="all"]').click()
        expect(self.page.locator("#sdResults")).to_contain_text("Both ports Up")
        self.page.set_viewport_size({"width": 320, "height": 850})
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 320)
        self.assert_no_page_errors()

    def test_ip_pagers_open_without_moving_the_page_and_show_complete_pages(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.set_viewport_size({"width": 1280, "height": 620})
        total = 113
        revision = "1"
        fail = []
        coverage = dict(total=2, devices=2, addresses=226)

        def report(route):
            params = parse_qs(urlparse(route.request.url).query)
            page, size = (int(params[key][0]) for key in ("page", "size"))
            if fail:
                fail.pop()
                return route.fulfill(status=503, json={"error": "Unavailable"})
            members = [dict(device=f"R{i}", device_ip=f"192.0.2.{i}", device_id=i, interface="Gi0/0",
                            state="up") for i in (1, 2)]
            groups = [dict(address=f"10.0.0.{i+1}", context="", members=members, up=2, count=2, up_agents=2)
                      for i in range((page-1)*size, min(total, page*size))]
            route.fulfill(json=dict(page=page, pages=(total+size-1)//size, size=size, total=total, priority=total,
                                    filtered=total, minutes=35, coverage=coverage, groups=groups, revision=revision))

        def search(route):
            data = route.request.post_data_json
            if data.get("suggest"):
                return route.fulfill(json={"ips": []})
            page, size = data["page"], data["size"]
            rows = [dict(address=f"10.0.0.{i+1}", device="R1", device_id=1, device_ip="192.0.2.1",
                         interface="Gi0/0", state="up") for i in range((page-1)*size, min(total, page*size))]
            route.fulfill(json=dict(page=page, pages=(total+size-1)//size, size=size, query=data["q"],
                                    count=total, devices=1, rows=rows, coverage=coverage))

        self.page.route("**/api/snmp/duplicate-ips?*", report)
        self.page.route("**/api/snmp/ip-search", search)
        self.page.goto(f"{BASE_URL}/ip-search")
        dad = self.page.locator("#sdResults")
        size = dad.locator("#sdPageSize")
        expect(dad.locator(".sd-group")).to_have_count(10)
        custom_picker = self.page.evaluate("CSS.supports('appearance','base-select')")
        if custom_picker:
            self.assert_pager_stays_put("snmpDuplicates", opens_above=True)
            size.click()
            size.locator("option").nth(1).click()
        else:
            size.select_option("50")
        expect(dad.locator(".sd-group")).to_have_count(50)
        expect(size).to_have_value("50")
        dad.get_by_role("button", name="Next").click()
        expect(dad.locator(".sd-group header b").first).to_have_text("10.0.0.51")
        dad.get_by_role("button", name="Next").click()
        expect(dad.locator(".sd-group")).to_have_count(13)
        expect(dad.get_by_role("button", name="Next")).to_be_disabled()
        fail.append(True)
        size.select_option("100")
        expect(self.page.locator("#sdLoadError")).to_be_visible()
        expect(size).to_have_value("50")
        size.select_option("100")
        expect(dad.locator(".pg-info")).to_have_text("Showing 101–113 of 113")
        expect(size).to_have_value("100")
        dad.get_by_role("button", name="Previous").click()
        expect(dad.locator(".sd-group")).to_have_count(100)
        revision = "2"
        dad.get_by_role("button", name="Next").click()
        expect(self.page.locator("#sdLoadError")).to_contain_text("changed while paging")
        self.page.locator("#sdRefresh").click()
        expect(self.page.locator("#sdLoadError")).to_be_hidden()
        expect(dad.locator(".sd-group")).to_have_count(100)
        self.page.locator("#ipSearchQ").fill("10.0.0.0/24")
        self.page.locator("#ipSearchGo").click()
        results = self.page.locator(".snmp-results")
        control = results.locator("select[data-ip-size]")
        expect(results.locator("tbody tr")).to_have_count(10)
        if custom_picker:
            # The search pager has the whole DAD report below it.
            control.focus()
            control.evaluate("el => el.scrollIntoView({block:'center',behavior:'instant'})")
            geometry = """el => [el.getBoundingClientRect().top,
                el.closest('.pager').offsetHeight, document.scrollingElement.scrollHeight]"""
            before = control.evaluate(geometry)
            control.press("Space")
            expect(control.locator("option").last).to_be_in_viewport(ratio=1)
            self.assertEqual(control.evaluate(geometry), before)
            box = control.bounding_box()
            first = control.locator("option").first.bounding_box()
            self.assertGreaterEqual(first["y"], box["y"] + box["height"] - 1)
            self.page.keyboard.press("End")
            self.page.keyboard.press("Enter")
        else:
            control.select_option("100")
        expect(results.locator("tbody tr")).to_have_count(100)
        results.get_by_role("button", name="Next").click()
        expect(results.locator("tbody tr")).to_have_count(13)
        expect(results.locator("tbody tr").first).to_contain_text("10.0.0.101")
        expect(dad.locator(".sd-group")).to_have_count(100)
        self.assert_no_page_errors()

    def test_snmp_duplicate_groups_show_only_device_readings_and_plain_port_names(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        def response(route):
            params = parse_qs(urlparse(route.request.url).query)
            member = {"device": "Core", "device_id": 1, "device_ip": "192.0.2.1", "id": 1,
                      "interface": "Eth-Trunk12", "if_index": 100, "description": "Campus <uplink>",
                      "state": "up", "polled_at": "2026-12-28T17:06:00Z", "source": "ipAddressTable",
                      "aggregate": "Eth-Trunk12", "member_count": 1,
                      "members": [{"name": "GE0/1", "state": "up", "lacp": "forwarding", "source": "LAG-MIB"}]}
            peer = {**member, "device": "Edge", "device_id": 2, "device_ip": "192.0.2.2", "id": 2,
                    "interface": "Vlan10", "polled_at": "2026-12-28T18:03:00Z", "members": [], "aggregate": "", "member_count": 0}
            groups = [{"address": "10.10.10.1", "context": "", "count": 2, "agents": 2, "up": 2, "up_agents": 2, "members": [member, peer]}]
            current_page=int(params.get("page",["1"])[0])
            size=int(params.get("size",["10"])[0])
            if current_page==2: groups[0].update(address="10.10.10.2", context="Campus & Lab")
            route.fulfill(json={"total": 16, "priority": 16, "pages": 2 if size==10 else 1, "page": current_page, "size":size, "minutes": 35,
                                "coverage": {"devices": 2, "total": 3, "legacy": 0, "addresses": 2},
                                "groups": [] if params.get("tier") == ["other"] else groups})
        self.page.route("**/api/snmp/duplicate-ips?*", response)
        self.page.goto(f"{BASE_URL}/backups")
        expect(self.page.locator("#ipSearchForm")).to_have_count(0)
        self.page.locator('a[data-tab="ip-search"]').click()
        panel = self.page.locator("#snmpDuplicates")
        expect(panel).to_contain_text("Both ports Up")
        expect(panel.locator(".sd-group header")).not_to_contain_text("Context")
        expect(panel.locator(".sd-state").first).to_contain_text("28 Dec 2026, 11:06 PM BDT")
        expect(panel.locator(".sd-state").nth(1)).to_contain_text("29 Dec 2026, 12:03 AM BDT")
        expect(panel.locator(".sd-state").first).not_to_contain_text("SNMP")
        expect(panel.locator("#snmpDupTitle")).to_have_text("Duplicate Address Detection")
        expect(panel.locator("#sdFind, [data-sd-tier=confirmed]")).to_have_count(0)
        expect(panel.locator("[data-sd-tier]")).to_have_text(["All 16", "High Risk 16", "Review 0", "Ignored"])
        expect(panel).not_to_contain_text("Backup review")
        expect(panel).not_to_contain_text("History")
        expect(panel.locator(".pager[data-pager=snmpDuplicates]")).to_contain_text("Page 1 of 2")
        pager=panel.locator(".pager[data-pager=snmpDuplicates]")
        expect(pager.locator(".pg-info")).to_have_text("Showing 1–10 of 16")
        expect(pager.locator(".pg-size select")).to_have_value("10")
        expect(panel.locator(".sd-controls #sdPageSize")).to_have_count(0)
        panel.get_by_role("button",name="Next",exact=True).click()
        expect(panel).to_contain_text("10.10.10.2")
        expect(panel.locator(".sd-group header")).to_contain_text("Context · Campus & Lab")
        expect(panel.locator(".pager[data-pager=snmpDuplicates]")).to_contain_text("Page 2 of 2")
        panel.get_by_role("button",name="Previous",exact=True).click()
        expect(panel).to_contain_text("10.10.10.1")
        size=panel.locator("#sdPageSize")
        expect(size).to_have_value("10")
        for choice in ("50","100"):
            with self.page.expect_request(lambda req: "/api/snmp/duplicate-ips?" in req.url and f"size={choice}" in req.url):
                size.select_option(choice)
            expect(panel.locator(".pager[data-pager=snmpDuplicates]")).to_contain_text("Page 1 of 1")
        expect(panel.locator(".sd-high-risk")).to_have_count(1)
        expect(panel).to_contain_text("Campus <uplink>")
        expect(self.page.locator("#ipDuplicatePanel, #ipAllVersions, [data-ip-source]")).to_have_count(0)
        expect(self.page.locator("#ip-search")).not_to_contain_text("Search every backup version")
        expect(panel.locator("#sdCoverage")).to_contain_text("devices with IP readings")
        expect(panel.get_by_text("Eth-Trunk12", exact=True)).to_be_visible()
        expect(panel.locator("details")).to_have_count(0)
        expect(panel).not_to_contain_text("ifIndex")
        self.page.set_viewport_size({"width": 320, "height": 850})
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 320)
        panel.locator('[data-sd-tier="other"]').click()
        expect(panel).to_contain_text("No groups match this filter")
        panel.locator('[data-sd-tier="all"]').click()
        expect(panel).to_contain_text("Both ports Up")
        self.assert_no_page_errors()

    def test_snmp_search_defaults_to_saved_readings_and_shows_plain_ports(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        def search(route):
            request = route.request.post_data_json
            row = {"address":"2001:db8::25", "prefix_length":64, "device":"Edge", "device_id":1,
                   "device_ip":"192.0.2.1", "interface":"Gi0/1", "description":"Campus uplink",
                   "context":"", "state":"up", "polled_at":"2026-12-29T06:43:00Z"}
            extra=[{**row,"address":"2001:db8::26","state":"down","address_status":"inaccessible","context":"Campus","subnet_match":"2001:db8::/64"},
                   {**row,"address":"2001:db8::27","state":"admin-down","address_status":"inaccessible"},
                   {**row,"address":"2001:db8::28","state":"up","address_status":"duplicate"}]
            route.fulfill(json={"query":request["q"], "coverage":{"devices":1, "total":2}, "minutes":35,
                                "count":4,"interfaces":4,"devices":1,"rows":[row,*extra],"page":1,"pages":1,"size":10})
        self.page.route("**/api/snmp/ip-search", search)
        self.page.goto(f"{BASE_URL}/ip-search")
        self.page.locator("#ipSearchQ").fill("2001:db8::/64")
        self.page.locator("#ipSearchGo").click()
        results = self.page.locator(".snmp-results")
        expect(self.page.locator("#ip-search")).to_contain_text("SNMP")
        expect(results.locator("tbody td").nth(0)).to_have_text("Edge")
        expect(results.locator("tbody td").nth(1)).not_to_contain_text("Interface IP")
        expect(results.locator("tbody td").nth(1)).to_contain_text("Gi0/1")
        expect(results.locator("tbody td").nth(2)).to_contain_text("2001:db8::25/64")
        expect(results.locator("tbody td").nth(2)).not_to_contain_text("Context")
        expect(results.locator("tbody tr").nth(1)).not_to_contain_text("Context · Campus")
        expect(results.locator("tbody tr").nth(1)).to_contain_text("Subnet match · 2001:db8::/64")
        expect(results.locator("tbody td").nth(2)).not_to_contain_text("Assigned IP")
        expect(results.locator("tbody td").nth(4).locator(".sd-badge")).to_have_text("Up")
        expect(results.locator("tbody tr").nth(1).locator("td").nth(4).locator(".sd-badge")).to_have_text("Down")
        expect(results.locator("tbody tr").nth(2).locator("td").nth(4).locator(".sd-badge")).to_have_text("Admin Down")
        expect(results.locator("tbody tr").nth(3).locator("td").nth(4).locator(".sd-badge")).to_have_text("Up")
        expect(results.locator("tbody tr").nth(3).locator("td").nth(2)).to_contain_text("Duplicate address")
        expect(results.locator("tbody tr").nth(3).locator("td").nth(4)).not_to_contain_text("Duplicate address")
        expect(results.locator("thead th")).to_have_count(6)
        expect(results.locator("thead th").nth(1)).to_have_text("Interface / Protocol")
        expect(results.locator("thead th").nth(4)).to_have_text("Status")
        expect(results.locator("thead th").nth(5)).to_have_text("Location")
        loc=results.locator("tbody tr").first.locator(".ip-location")
        expect(loc).to_contain_text("SNMP")
        expect(loc).to_contain_text("29 Dec 2026, 12:43 PM BDT")
        expect(self.page.locator("#snmpDuplicates")).to_be_visible()
        for width in (390, 320):
            self.page.set_viewport_size({"width":width, "height":840})
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width)
        self.page.locator("#ipSearchClear").click()
        expect(self.page.locator("#snmpDuplicates")).to_be_visible()
        self.assert_no_page_errors()

    def test_completed_ip_refresh_retry_reloads_report_once(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.clock.install()
        requests = []
        reports = []

        def refresh(route):
            requests.append(route.request.method)
            if len(requests) == 1:
                return route.fulfill(status=503, json={"error": "Response lost"})
            route.fulfill(json={"status": "complete", "attempted": 1, "examined": 1})

        def report(route):
            reports.append(route.request.url)
            route.fulfill(json=dict(total=0, priority=0, page=1, pages=1, minutes=35, groups=[],
                                    coverage=dict(devices=min(2, len(requests) + 1), total=2, addresses=8)))

        self.page.route("**/api/snmp/ip-refresh", refresh)
        self.page.route("**/api/snmp/duplicate-ips?*", report)
        self.page.goto(f"{BASE_URL}/ip-search")
        expect(self.page.locator("#sdRefreshStatus")).to_contain_text("Retrying")
        expect(self.page.locator("#sdCoverage")).to_contain_text("Missing 1")
        self.page.clock.fast_forward(5100)
        expect(self.page.locator("#sdCoverage")).to_contain_text("2 of 2 devices")
        expect(self.page.locator("#sdRefreshStatus")).to_be_hidden()
        self.page.clock.fast_forward(25000)
        self.assertEqual(requests, ["POST", "POST"])
        self.assertEqual(len(reports), 2)
        self.assert_no_page_errors()

    def test_missing_ip_device_coverage_drilldown(self):
        self.sign_in(ADMIN_USERNAME,ADMIN_PASSWORD)
        requests=[]
        completed=[False]
        def auto_refresh(route):
            requests.append(route.request.method)
            if requests == ["POST", "GET"]:
                return route.fulfill(status=503, json={"error": "Temporary outage"})
            if route.request.method=="GET":completed[0]=True
            return route.fulfill(json={"status":"complete" if completed[0] else "queued",
                "attempted":1 if completed[0] else 0,"examined":1 if completed[0] else 0})
        self.page.route("**/api/snmp/ip-refresh",auto_refresh)
        self.page.route("**/api/snmp/duplicate-ips?*",lambda r:r.fulfill(json={
            "total":0,"priority":0,"confirmed_total":0,"page":1,"pages":1,"minutes":35,
            "coverage":{"devices":20 if completed[0] else 19,"total":20,"legacy":0,"addresses":334},"groups":[]}))
        self.page.clock.install()
        self.page.route("**/api/snmp/ip-coverage?*",lambda r:r.fulfill(json={
            "missing":1,"total":20,"page":1,"pages":1,"size":10,"minutes":35,
            "rows":[{"id":22,"name":"Fixture missing router","ip":"192.0.2.22",
                     "last_poll_at":"2026-12-29T06:43:00Z","reason":"SNMP poll OK; no current eligible IP-MIB addresses"}]}))
        self.page.goto(f"{BASE_URL}/ip-search")
        expect(self.page.locator("#sdRefreshStatus")).to_contain_text("Refreshing missing readings")
        self.assertEqual(requests,["POST"])
        self.page.locator("#sdRefresh").click()
        expect(self.page.locator("#sdCoverage")).to_contain_text("Missing 1")
        self.assertEqual(requests,["POST"])
        self.page.get_by_role("button",name="Missing 1",exact=True).click()
        panel=self.page.locator("#sdCoverageDetails")
        expect(panel).to_be_visible()
        expect(panel).to_have_attribute("open","")
        expect(panel).to_contain_text("Fixture missing router")
        expect(panel).to_contain_text("192.0.2.22")
        expect(panel).to_contain_text("SNMP poll OK; no current eligible IP-MIB addresses")
        self.page.set_viewport_size({"width":320,"height":840})
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"),320)
        self.page.locator("#sdCoverageClose").click()
        expect(panel).to_be_hidden()
        self.page.clock.fast_forward(21000)
        expect(self.page.locator("#sdRefreshStatus")).to_contain_text("Retrying")
        self.page.clock.fast_forward(5100)
        expect(self.page.locator("#sdCoverage")).to_contain_text("20 of 20 devices")
        expect(self.page.get_by_role("button",name="Missing 1",exact=True)).to_have_count(0)
        expect(self.page.locator("#sdRefreshStatus")).to_be_hidden()
        self.assertEqual(requests,["POST","GET","GET"])
        ignored = self.page.locator('[data-sd-tier="ignored"]')
        self.page.route("**/api/snmp/duplicate-ips?*", lambda r: r.fulfill(
            status=503, json={"error": "Temporary outage"}), times=1)
        ignored.click()
        expect(self.page.locator("#sdSummary")).to_have_text("Readings unavailable")
        expect(ignored).to_have_attribute("aria-pressed", "true")
        ignored.click()
        expect(self.page.locator("#sdSummary")).to_contain_text("ignored pairs")
        self.assert_no_page_errors()

    def test_no_current_evidence_even_with_backup_index(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.page.set_viewport_size({"width":390,"height":844})
        self.page.route("**/api/snmp/ip-refresh", lambda r:r.fulfill(json={"status":"idle"}))
        self.page.route("**/api/snmp/duplicate-ips?*", lambda r:r.fulfill(json={
            "total":0,"priority":0,"page":1,"pages":1,"minutes":60,"groups":[],
            "coverage":{"total":1,"devices":0,"addresses":0,"indexed":1}}))
        self.page.goto(f"{BASE_URL}/ip-search")
        expect(self.page.locator("#sdSummary")).to_have_text("No current SNMP evidence")
        expect(self.page.locator('[data-sd-tier="all"]')).to_have_text("All")
        self.page.locator('[data-sd-tier="risk"]').click()
        expect(self.page.locator("#sdSummary")).to_have_text("High Risk · No current SNMP evidence")
        expect(self.page.locator("#sdCoverage")).to_contain_text("Missing 1")
        expect(self.page.locator("#ipSearchQ")).to_have_attribute("placeholder", "IP or CIDR")

    def test_hybrid_ip_search_route_status_backup_date_and_type_filter(self):
        self.sign_in(ADMIN_USERNAME,ADMIN_PASSWORD)
        base={"device_id":1,"device":"Fixture router","device_ip":"192.0.2.1","context":"",
              "address":"2001:db8::","prefix_length":64,"description":"Fixture route description","vendor":"cisco_ios","backup_at":"2026-12-28T04:30:00Z"}
        rows=[{**base,"state":"backup","interface":"BGP","outgoing_interface":"Vlanif100","context":"SERVICE-DATA","protocol":"BGP Neighbor","kind":"bgp","relation":"More-specific prefix",
               "details":{"local_as":63961,"remote_as":63961,"family":"ipv6"}},
              {**base,"state":"backup","interface":"Static · TenGigabitEthernet0/0/21.802","verification":"unverified","protocol":"Static","outgoing_interface":"TenGigabitEthernet0/0/21.802","kind":"route","relation":"Covering route",
               "details":{"line":"ipv6 route 2001:db8::/64 <hidden>"},"backup_at":"2026-12-28T04:30:00Z"}]
        scopes=[]
        def search(route):
            p=route.request.post_data_json
            self.assertTrue(p["destinations_only"])
            if p.get("suggest"):return route.fulfill(json={"ips":[]})
            kind=p.get("kind","all")
            found=rows if kind=="all" else [r for r in rows if r["kind"]==kind]
            return route.fulfill(json={"query":p["q"],"kind":kind,"count":len(found),"devices":1,
                "interfaces":0,"counts":{"all":2,"interface":0,"route":1,"bgp":1},
                "coverage":{"devices":1,"total":1,"indexed":1,"backup_route_devices":1},
                "minutes":35,"rows":found,"page":1,"pages":1,"size":10})
        def duplicates(route):
            scopes.append(parse_qs(urlparse(route.request.url).query).get("subnet",[]))
            return route.fulfill(json={"total":0,"confirmed_total":0,"priority":0,"groups":[],
                "page":1,"pages":1,"minutes":35,"coverage":{"devices":1,"total":1,"addresses":1,"legacy":0}})
        self.page.route("**/api/snmp/ip-search",search)
        self.page.route("**/api/snmp/duplicate-ips?*",duplicates)
        self.page.goto(f"{BASE_URL}/ip-search")
        self.page.locator("#ipSearchQ").fill("2001:db8::25")
        self.page.locator("#ipSearchGo").click()
        results=self.page.locator(".snmp-results")
        expect(results.locator("tbody tr")).to_have_count(2)
        coverage=results.locator(".ip-results-toolbar .ip-results-coverage")
        expect(coverage).to_contain_text("SNMP IPs: 1/1 devices")
        expect(coverage).to_contain_text("Indexed backups: 1")
        expect(self.page.locator("#ipSearchHelp")).to_contain_text("Subnet overlap")
        expect(results.locator(".ip-results-coverage")).to_have_count(1)
        self.assertEqual(coverage.evaluate("el => getComputedStyle(el).textAlign"), "right")
        self.assertTrue(coverage.evaluate("""el => {
            const tabs = el.parentElement.querySelector(".ip-kind-filters").getBoundingClientRect();
            const text = el.getBoundingClientRect();
            const table = el.closest(".snmp-results").querySelector(".snmp-result-table").getBoundingClientRect();
            return Math.abs((tabs.top + tabs.bottom) / 2 - (text.top + text.bottom) / 2) < 2
                && text.left >= tabs.right && Math.abs(text.right - table.right) < 2;
        }"""))
        expect(results.locator("header .ip-results-coverage")).to_have_count(0)
        expect(results.locator(".pager[data-pager=ipSearch] select[data-ip-size]")).to_be_visible()
        expect(results.locator(".pager[data-pager=ipSearch] select[data-ip-size] option")).to_have_count(4)
        expect(results.locator("tbody tr").nth(1).locator(".ip-location")).to_contain_text("Backup · Unverified")
        expect(results.locator("tbody tr").nth(1).locator(".ip-location")).to_contain_text("28 Dec 2026, 10:30 AM BDT")
        expect(results.locator("tbody tr").nth(1).locator(".ip-port-status")).to_have_text("N/A")
        expect(results.locator("tbody tr").nth(1).locator(".ip-result-type")).to_have_text("Static Route")
        expect(results.locator("tbody tr").nth(1)).not_to_contain_text("TenGigabitEthernet0/0/21.802")
        expect(results.locator("tbody tr").first).not_to_contain_text("Vlanif100")
        expect(results.locator("tbody")).not_to_contain_text("SERVICE-DATA")
        expect(results.locator("tbody")).not_to_contain_text("Out:")
        expect(results.locator("tbody tr").nth(1)).to_contain_text("2001:db8::/64")
        expect(results.locator("tbody tr").first).to_contain_text("BGP Neighbor")
        expect(results.locator("tbody tr").first).to_contain_text("Fixture route description")
        for unwanted in ("cisco_ios", "Local AS", "Peer AS", "More-specific prefix", "Covering route", "Destination subnet", "Configuration"):
            expect(results.locator("tbody")).not_to_contain_text(unwanted)
        expect(results.locator("tbody tr").first.locator(".ip-port-status")).to_have_text("N/A")
        expect(results.locator("tbody tr").first.locator(".ip-location")).to_contain_text("Backup")
        expect(results).not_to_contain_text("recent route readings")
        expect(results).not_to_contain_text("route limit")
        expect(results.locator(".ip-config")).to_have_count(0)
        expect(self.page.locator("#snmpDuplicates")).to_be_visible()
        self.assertTrue(scopes)
        self.assertTrue(all(not scope for scope in scopes))
        results.locator('[data-ip-kind="bgp"]').click()
        expect(results.locator("tbody tr")).to_have_count(1)
        expect(results.locator(".ip-location")).to_contain_text("Backup")
        expect(results.locator(".ip-location")).to_contain_text("28 Dec 2026, 10:30 AM BDT")
        expect(results.locator("[data-ip-kind]")).to_have_text(
            ["All 2", "Interfaces 0", "Static Routes 1", "BGP 1"])
        results.locator('[data-ip-kind="route"]').click()
        expect(results.locator(".ip-result-type")).to_have_text("Static Route")
        expect(results).not_to_contain_text("Next hop")
        results.get_by_role("button",name="All 2",exact=True).click()
        expect(results.locator("tbody tr")).to_have_count(2)
        expect(results.locator("tbody tr").filter(has_text="::/0")).to_have_count(0)
        self.page.set_viewport_size({"width":320,"height":840})
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"),320)
        self.assert_no_page_errors()

    def test_ip_search_legacy_link_suggestions_and_paging_only_use_device_readings(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        requests = []
        sort_requests=[]
        self.page.on("request", lambda req: requests.append(urlparse(req.url).path))
        def search(route):
            payload = route.request.post_data_json
            if payload.get("suggest"):
                route.fulfill(json={"ips": ["192.0.2.25"]})
                return
            page = payload["page"]
            sort_requests.append((page,payload.get("direction")))
            row = {"address": "192.0.2.25", "prefix_length": None, "device": f"Edge-{page}",
                   "device_id": page, "device_ip": "192.0.2.1", "interface": "Gi0/1", "description": "",
                   "context": "", "state": "unknown", "polled_at": "2026-12-29T06:43:00Z"}
            route.fulfill(json={"query": payload["q"], "coverage": {"devices": 11, "total": 11}, "minutes": 35,
                                "count": 11, "interfaces": 11, "devices": 11, "rows": [row],
                                "page": page, "pages": 2, "size": 10,"direction":payload["direction"]})
        self.page.route("**/api/snmp/ip-search", search)
        self.page.goto(f"{BASE_URL}/backups#ip-search")
        self.page.wait_for_url("**/ip-search")
        field = self.page.locator("#ipSearchQ")
        field.fill("not an IP")
        field.press("Enter")
        expect(field).to_have_attribute("aria-invalid", "true")
        field.fill("192.0.2")
        expect(self.page.locator("#ipSuggestions")).to_contain_text("192.0.2.25")
        field.press("ArrowDown")
        field.press("Enter")
        expect(field).to_have_value("192.0.2.25")
        field.press("Enter")
        expect(self.page.locator(".snmp-results")).to_contain_text("Edge-1")
        status_cell=self.page.locator('.snmp-results td[data-label="Status"]')
        expect(status_cell).not_to_contain_text("29 Dec 2026")
        expect(status_cell).not_to_contain_text("SNMP")
        expect(self.page.locator('.snmp-results td[data-label="Location"]')).to_contain_text("29 Dec 2026")
        self.page.locator('[data-ip-nav="next"]').click()
        expect(self.page.locator(".snmp-results")).to_contain_text("Edge-2")
        header=self.page.locator('th[data-sort="address"]')
        self.assertEqual(sort_requests[-1], (2, "relevance"))
        expect(header).to_have_attribute("aria-sort","none")
        header.locator("button").click()
        expect(header).to_have_attribute("aria-sort","ascending")
        header.locator("button").click()
        expect(header).to_have_attribute("aria-sort","descending")
        expect(self.page.locator(".snmp-results")).to_contain_text("Edge-1")
        self.assertEqual(sort_requests[-1],(1,"desc"))
        self.page.set_viewport_size({"width":320,"height":840})
        mobile=self.page.locator("[data-ip-sort]")
        expect(mobile).to_be_visible()
        mobile.click()
        expect(mobile).to_contain_text("Ascending")
        self.assertEqual(sort_requests[-1],(1,"asc"))
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"),320)
        self.page.locator("#ipSearchClear").click()
        expect(self.page.locator("#snmpDuplicates")).to_be_visible()
        self.assertIn("/api/snmp/duplicate-ips", requests)
        self.assertFalse(any(p.startswith(("/api/config-ip-", "/api/backups")) for p in requests))
        self.assert_no_page_errors()

    def test_viewer_can_open_full_backup_without_export_controls(self):
        self.sign_in(VIEWER_USERNAME, VIEWER_PASSWORD)
        latest = {"file": "core.txt", "size": 100, "time": "2026-01-01 12:00:00"}
        config = "hostname Core\nusername demo secret TEST-ONLY-SECRET"
        self.page.route("**/api/backups?*", lambda route: route.fulfill(json=[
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

    def test_smaller_approval_is_hidden_for_normal_device_selection(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        rows=[{"id": i,"name": f"Lab switch {i}","ip": f"192.0.2.{i}","port":22,
               "device_type":"cisco_ios","last_status":status,"backup_enabled":enabled}
              for i,status,enabled in [(1,"SUCCESS",True),(2,"FAILED",True),(3,"FAILED",False)]]
        data={"rows":rows,"page":1,"pages":1,"size":10,"total":3,"ping":{},
              "counts":{"all":3,"online":3,"offline":0,"failed":1}}
        self.page.route("**/api/devices?*",lambda route:route.fulfill(json=data))
        self.page.route("**/api/ping*",lambda route:route.fulfill(json={}))
        self.page.goto(f"{BASE_URL}/devices")
        checkbox=self.page.locator('#devList .sel')
        checkbox.first.wait_for()
        approve=self.page.locator('#approveSmaller')
        checkbox.nth(0).check()
        expect(self.page.locator('#runSel')).to_be_visible()
        expect(approve).to_be_hidden()
        checkbox.nth(0).uncheck()
        checkbox.nth(1).check()
        expect(approve).to_be_visible()
        checkbox.nth(2).check()
        expect(approve).to_be_hidden()
        checkbox.nth(1).uncheck()
        expect(approve).to_be_hidden()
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
        self.assert_pager_stays_put("devices")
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
                if width == 320:
                    self.assert_pager_stays_put("devices")
        self.page.set_viewport_size({"width": 1440, "height": 900})
        self.assertEqual(credit.evaluate("(el) => getComputedStyle(el).position"), "fixed")
        self.assert_no_page_errors()

    def test_mobile_menu_opens_closes_and_dashboard_has_no_horizontal_overflow(self):
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.sign_in(VIEWER_USERNAME, VIEWER_PASSWORD)
        self.assertEqual(self.page.locator("#sshCard").count(), 0)
        self.assertEqual(self.page.locator("#dashEmptyAction").count(),0)
        expect(self.page.locator("#dashBrief")).to_contain_text("Ask an administrator")
        self.assertEqual(self.page.locator('.network-actions a[href="/devices"]').count(), 0)
        self.assertTrue(self.page.locator('.network-actions a[href="/backups#search"]').is_visible())
        self.assertEqual(self.page.locator("#dashIpSearch").count(),0)
        self.assertEqual(self.page.locator("#dashDad").count(),0)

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
