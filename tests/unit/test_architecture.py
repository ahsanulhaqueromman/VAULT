"""The dependency rule holds for every migrated layer (core/architecture.py), without Django."""
import unittest
from pathlib import Path

from core.architecture import CLEAN, MIGRATED, check

ROOT = Path(__file__).resolve().parents[2]


class ArchitectureTests(unittest.TestCase):
    def test_clean_layers_point_inwards(self):
        broken = [v for v in check(ROOT) if v.path.split("/")[0] in CLEAN]
        self.assertEqual(broken, [], "\n".join(map(str, broken)))

    def test_migrated_apps_follow_every_rule(self):
        broken = [v for v in check(ROOT) if any(f"/{app}" in v.path or v.path.endswith(app) for app in MIGRATED)]
        self.assertEqual(broken, [], "\n".join(map(str, broken)))


if __name__ == "__main__":
    unittest.main()
