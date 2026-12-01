import os
import unittest
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright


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

    def test_admin_can_load_dashboard_settings_and_change_theme(self):
        self.sign_in(ADMIN_USERNAME, ADMIN_PASSWORD)
        self.assertIn("r-admin", self.page.locator("body").get_attribute("class"))
        self.assertTrue(self.page.locator("#pageName").inner_text())

        settings_response = self.page.goto(f"{BASE_URL}/settings")
        self.assertEqual(settings_response.status, 200)
        self.assertEqual(self.page.locator("body").get_attribute("data-page"), "settings")

        self.page.locator("#userMenu summary").click()
        self.page.locator("#themeBtn").click()
        self.assertEqual(self.page.locator("html").get_attribute("data-theme"), "light")
        self.assertEqual(self.page.evaluate("localStorage.getItem('dbms_theme')"), "light")

        self.page.locator("#themeBtn").click()
        self.assertEqual(self.page.locator("html").get_attribute("data-theme"), "dark")
        self.page.reload()
        self.assertEqual(self.page.locator("html").get_attribute("data-theme"), "dark")
        self.assert_no_page_errors()

    def test_viewer_cannot_open_admin_settings(self):
        self.sign_in(VIEWER_USERNAME, VIEWER_PASSWORD)
        self.assertIn("r-viewer", self.page.locator("body").get_attribute("class"))
        self.assertEqual(self.page.locator("body").get_attribute("data-page"), "dashboard")
        self.assertEqual(self.page.locator("#side a[href='/settings']").count(), 0)

        response = self.page.goto(f"{BASE_URL}/settings")
        self.assertEqual(response.status, 403)
        self.assert_no_page_errors()

    def test_mobile_menu_opens_closes_and_dashboard_has_no_horizontal_overflow(self):
        self.context.set_viewport_size({"width": 390, "height": 844})
        self.sign_in(VIEWER_USERNAME, VIEWER_PASSWORD)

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
