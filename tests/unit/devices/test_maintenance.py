"""Device maintenance window validation and state transitions."""
import unittest
from datetime import datetime, timedelta, timezone

from application.devices.use_cases import DeviceUseCases
from domain.devices.entities import Device
from domain.shared.errors import NotFound, ValidationError
from tests.unit.devices.fakes import FakeBox, FakeInitialBackup, FakeRepo


class MaintenanceTests(unittest.TestCase):
    def make_uc(self):
        repo = FakeRepo([Device(id=1, ip="10.0.0.1", device_type="cisco_ios", name="core-1")])
        return DeviceUseCases(repo=repo, box=FakeBox(), initial_backup=FakeInitialBackup())

    def test_set_and_clear_maintenance_window(self):
        uc = self.make_uc()
        now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
        dev = uc.set_maintenance(1, hours=4, reason="  Fiber splice  ", now=now)
        self.assertEqual(dev.maintenance_until, now + timedelta(hours=4))
        self.assertEqual(dev.maintenance_reason, "Fiber splice")
        self.assertTrue(dev.in_maintenance(now + timedelta(hours=1)))
        self.assertFalse(dev.in_maintenance(now + timedelta(hours=5)))

        cleared = uc.set_maintenance(1, clear=True)
        self.assertIsNone(cleared.maintenance_until)
        self.assertEqual(cleared.maintenance_reason, "")
        self.assertFalse(cleared.in_maintenance(now))

    def test_invalid_duration_or_missing_device_rejected(self):
        uc = self.make_uc()
        for bad in (-1, 169, "abc", True, None):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                uc.set_maintenance(1, hours=bad)
        with self.assertRaises(NotFound):
            uc.set_maintenance(999, hours=2)


if __name__ == "__main__":
    unittest.main()
