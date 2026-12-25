"""Check that the browser can discover VAULT before sign-in without exposing dashboard data."""
import json
import struct
from urllib.parse import urljoin
from unittest.mock import patch

from application.accounts.use_cases import AccountUseCases

from django.templatetags.static import static
from django.test import TestCase, override_settings
from django.conf import settings

from infrastructure.accounts.models import User


class WebAppTests(TestCase):
    @override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
    def test_privileged_login_cannot_remember_and_cookie_flags_hold(self):
        password = "Initial password for integration test!"
        for role in ("admin", "operator", "viewer"):
            with self.subTest(role=role):
                self.client.logout()
                user = User.objects.create_user(username=role, password=password, role=role)
                response = self.client.post("/login", {
                    "username": user.username, "password": password, "remember": "1",
                }, secure=True)
                self.assertEqual(response.status_code, 302)
                self.assertEqual(self.client.session["_remember"], role == "viewer")
                self.assertEqual(self.client.session.get_expire_at_browser_close(), role != "viewer")
                cookie = response.cookies[settings.SESSION_COOKIE_NAME]
                self.assertTrue(cookie["secure"])
                self.assertTrue(cookie["httponly"])
                self.assertEqual(cookie["samesite"], "Lax")
                self.assertEqual(bool(cookie["max-age"]), role == "viewer")

    def test_existing_privileged_remembered_sessions_are_revoked(self):
        for role in ("admin", "operator"):
            with self.subTest(role=role):
                user = User.objects.create_user(username=role, role=role)
                self.client.force_login(user)
                session = self.client.session
                session["_remember"] = True
                session.save()
                response = self.client.get("/api/me", secure=True)
                self.assertEqual(response.status_code, 401)
                self.assertNotIn("_auth_user_id", self.client.session)

    def test_normal_login_and_password_change_still_work(self):
        old_password = "Initial password for integration test!"
        new_password = "New password for integration test!"
        user = User.objects.create_user(username="reader", password=old_password, role="viewer")
        response = self.client.post("/login", {"username": user.username, "password": old_password}, secure=True)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))
        response = self.client.post("/api/me/password", json.dumps({
            "current": old_password, "new": new_password,
        }), content_type="application/json", secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/api/me", secure=True).status_code, 200)
        user.refresh_from_db()
        self.assertTrue(user.check_password(new_password))
        self.assertFalse(user.check_password(old_password))

    def test_login_cannot_create_session_after_password_reset(self):
        old_password = "Initial password for integration test!"
        user = User.objects.create_user(username="reader", password=old_password, role="viewer")
        sign_in = AccountUseCases.sign_in

        def reset_after_check(use_cases, *args, **kwargs):
            result = sign_in(use_cases, *args, **kwargs)
            if result[1] == "ok":
                user.set_password("Administrator reset integration password!")
                user.save(update_fields=["password"])
            return result

        with patch.object(AccountUseCases, "sign_in", reset_after_check):
            response = self.client.post("/login", {"username": user.username, "password": old_password}, secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_password_change_cannot_keep_session_after_admin_reset(self):
        old_password = "Initial password for integration test!"
        user = User.objects.create_user(username="reader", password=old_password, role="viewer")
        self.client.force_login(user)
        change = AccountUseCases.change_own_password

        def reset_after_change(use_cases, *args, **kwargs):
            change(use_cases, *args, **kwargs)
            user.set_password("Administrator reset integration password!")
            user.save(update_fields=["password"])

        with patch.object(AccountUseCases, "change_own_password", reset_after_change):
            response = self.client.post("/api/me/password", json.dumps({
                "current": old_password, "new": "New password for integration test!",
            }), content_type="application/json", secure=True)
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("_auth_user_id", self.client.session)

    def get_asset(self, path, content_type):
        response = self.client.get(path, secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"].split(";")[0], content_type)
        return b"".join(response) if response.streaming else response.content

    def test_anonymous_manifest_icons_and_authenticated_start_page(self):
        user = User.objects.create(username="reader", role="viewer")
        path = static("vault.webmanifest")
        manifest = json.loads(self.get_asset(path, "application/manifest+json"))
        self.assertEqual(manifest["display"], "standalone")
        self.assertEqual(manifest["scope"], "/")
        self.assertEqual(manifest["start_url"], "/dashboard")
        icons = {icon["sizes"]: icon for icon in manifest["icons"]}
        for size in (192, 512):
            icon = icons[f"{size}x{size}"]
            png = self.get_asset(urljoin(path, icon["src"]), "image/png")
            self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertEqual(struct.unpack(">II", png[16:24]), (size, size))

        start = manifest["start_url"]
        self.assertRedirects(self.client.get(start, secure=True), "/login?next=/dashboard",
                             fetch_redirect_response=False)
        login = self.client.get("/login", secure=True)
        self.client.force_login(user)
        dashboard = self.client.get(start, secure=True)
        for response in (login, dashboard):
            self.assertContains(response, f'rel="manifest" href="{path}')
            self.assertContains(response, 'id="installApp" hidden', count=1)
            self.assertContains(response, static("js/core/install-app.js"))
