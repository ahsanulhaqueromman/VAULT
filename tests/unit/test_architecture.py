"""The dependency rule holds for the whole project (core/architecture.py), without Django."""
import unittest
from pathlib import Path

from core.architecture import OLD_TIERS, check

ROOT = Path(__file__).resolve().parents[2]


class ArchitectureTests(unittest.TestCase):
    def test_every_dependency_points_inwards(self):
        broken = check(ROOT)
        self.assertEqual(broken, [], "\n".join(map(str, broken)))

    def test_old_tier_folders_are_gone(self):
        for tier in OLD_TIERS:
            self.assertFalse(any((ROOT / tier).rglob("*.py")), f"{tier}/ must not come back")


if __name__ == "__main__":
    unittest.main()
