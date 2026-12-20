"""Check that the browser can discover VAULT before sign-in without exposing dashboard data."""
import json
import struct
from urllib.parse import urljoin

from django.templatetags.static import static
from django.test import TestCase

from infrastructure.accounts.models import User


class WebAppTests(TestCase):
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
