"""Form errors name the field they are about, so the page can show the message under that field."""
import unittest

from domain.devices import rules as device_rules
from domain.radius import rules as radius_rules
from domain.scheduling import rules as scheduling_rules
from domain.scheduling.rules import DEFAULTS
from domain.shared.errors import Conflict, DomainError, ValidationError


class ErrorFieldTests(unittest.TestCase):
    def field_of(self, fn, *args, **kwargs):
        with self.assertRaises(ValidationError) as caught:
            fn(*args, **kwargs)
        return caught.exception.field

    def test_field_is_optional(self):
        self.assertIsNone(DomainError("x").field)
        self.assertEqual(Conflict("taken", field="username").field, "username")

    def test_device_form_fields(self):
        v = device_rules.validate
        self.assertEqual(self.field_of(v, {"ip": "not an ip!"}), "ip")
        self.assertEqual(self.field_of(v, {"ip": "10.0.0.1", "device_type": "nope"}), "device_type")
        self.assertEqual(self.field_of(v, {"ip": "10.0.0.1", "port": "abc"}), "port")
        self.assertEqual(self.field_of(v, {"ip": "10.0.0.1", "port": "70000"}), "port")
        self.assertEqual(self.field_of(v, {"ip": "10.0.0.1", "name": "x" * 101}), "name")
        basics = device_rules.require_basics
        self.assertEqual(self.field_of(basics, v({"device_type": "cisco_ios"})), "ip")
        self.assertEqual(self.field_of(basics, v({"ip": "10.0.0.1"})), "device_type")

    def test_radius_form_fields(self):
        self.assertEqual(self.field_of(radius_rules.username, "bad name"), "username")
        self.assertEqual(self.field_of(radius_rules.password, {"password": "short"}, True), "password")
        self.assertEqual(self.field_of(radius_rules.text, {"role": "x" * 99}, "role", 50), "role")
        vendor = sorted(radius_rules.VENDOR_KEYS)[0]
        nas = radius_rules.nas_batch
        self.assertEqual(self.field_of(nas, "", "", vendor), "nasname")
        self.assertEqual(self.field_of(nas, "300.1.1.1", "", vendor), "nasname")
        self.assertEqual(self.field_of(nas, "10.0.0.1, 10.0.0.2", "a", vendor), "name")
        self.assertEqual(self.field_of(nas, "10.0.0.1", "", vendor, secret="short"), "secret")
        self.assertEqual(self.field_of(nas, "10.0.0.1", "", "no-such-vendor"), "vendor")

    def test_settings_form_fields(self):
        clean = scheduling_rules.clean_settings
        base = dict(DEFAULTS, workers="10")
        self.assertEqual(self.field_of(clean, dict(base, workers="x"), DEFAULTS, 50), "workers")
        self.assertEqual(self.field_of(clean, dict(base, workers="99"), DEFAULTS, 50), "workers")
        self.assertEqual(self.field_of(clean, dict(base, sched_mode="interval", sched_every="2"), DEFAULTS, 50),
                         "sched_every")
        self.assertEqual(self.field_of(clean, dict(base, sched_at="25:00"), DEFAULTS, 50), "sched_at")
        self.assertEqual(self.field_of(clean, dict(base, sched_days="40"), DEFAULTS, 50), "sched_days")


if __name__ == "__main__":
    unittest.main()
