import unittest
from pathlib import Path
from unittest import mock

from core.environment import data_directory, load_dotenv, protected_data_path
from deploy.build.build_release import wanted


class StoragePathTests(unittest.TestCase):
    def test_dotenv_and_upgrade_agree_on_relative_path(self):
        root = Path.cwd().resolve()
        source = mock.Mock()
        source.read_text.return_value = 'export DBMS_DATA="nested/my files" # local\nDBMS_DATA=other'
        values = {}
        load_dotenv(source, values)
        self.assertEqual(data_directory(root, values), root / "nested/my files")
        self.assertEqual(protected_data_path(root, values), "nested/my files")
        self.assertEqual(protected_data_path(root, {}), "data")
        self.assertEqual(protected_data_path(root, {"DBMS_DATA": str(root / "archive")}), "archive")
        self.assertEqual(protected_data_path(root, {"DBMS_DATA": "../storage"}), "")

    def test_unreadable_dotenv_never_falls_back_to_default_storage(self):
        source = mock.Mock()
        source.read_text.side_effect = PermissionError
        with self.assertRaises(PermissionError):
            load_dotenv(source, {})

    def test_rejects_unsafe_exclusions(self):
        for path in (".", "..", "sub/..", "all[1]"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                protected_data_path(Path.cwd(), {"DBMS_DATA": path})

    def test_release_excludes_local_artifacts(self):
        for path in ("Microsoft/Windows/PowerShell/ModuleAnalysisCache", ".ruff_cache/abc", ".env.local",
                     "docs/.pytest_cache/item", "data/secret.key", "private-data/device/config.txt", "server.dump"):
            self.assertFalse(wanted(Path(path)), path)
        self.assertTrue(wanted(Path("presentation/templates/logs/index.html")))
