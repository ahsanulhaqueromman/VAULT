import base64
from io import BytesIO

from django.templatetags.static import static
from django.test import TestCase
from PIL import Image

from infrastructure.accounts.models import User


class SiteLogoTests(TestCase):
    endpoint = "/api/settings/logo"
    pixels = {"width": 1, "height": 1, "pixels": base64.b64encode(b"\x12\x34\x56\xff").decode()}

    def upload(self, data):
        return self.client.put(self.endpoint, data, content_type="application/json")

    def test_admin_can_publish_and_restore_without_changing_credit(self):
        self.client.force_login(User.objects.create(username="brand-admin", role="admin"))
        self.assertEqual(self.upload(self.pixels).status_code, 200)
        page = self.client.get("/settings")
        self.assertContains(page, 'class="vault-credit"')
        self.assertContains(page, f'Powered by <img src="{static("img/bdren-logo.png")}"')
        self.assertContains(page, 'src="/branding/logo"')
        self.assertEqual(self.upload({**self.pixels, "width": 361}).status_code, 400)
        self.assertEqual(self.upload({**self.pixels, "pixels": "invalid!"}).status_code, 400)
        self.assertEqual(self.upload({**self.pixels, "pixels": "AAAAAA=="}).status_code, 400)
        response = self.client_class().get("/branding/logo")
        self.assertEqual(response["Content-Type"], "image/png")
        with Image.open(BytesIO(response.content)) as image:
            self.assertEqual(image.getpixel((0, 0)), (18, 52, 86, 255))
        self.assertEqual(self.client.delete(self.endpoint).status_code, 200)
        self.assertEqual(self.client.get("/branding/logo").url, static("img/bdren-logo.png"))

    def test_non_admin_cannot_change_logo(self):
        self.assertEqual(self.upload(self.pixels).status_code, 401)
        for role in ("viewer", "operator"):
            self.client.force_login(User.objects.create(username=role, role=role))
            self.assertEqual(self.upload(self.pixels).status_code, 403)
            self.assertEqual(self.client.delete(self.endpoint).status_code, 403)
