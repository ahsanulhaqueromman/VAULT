"""Changes to review: the line counts (masked), the wording and the bell card; the review use cases."""
import unittest

from application.backups.use_cases import BackupUseCases
from domain.backups import change_alert
from domain.shared.errors import NotFound

OLD = "hostname r1\nsnmp-server community Pub1ic RO\nntp server 192.0.2.1\n"


class Actions:
    def review_change(self, change_id, username):
        return {"ip": "10.0.0.1", "name": "r1", "file": "2026/Dec/01/r1.txt"} if change_id == 1 else None

    def review_all_changes(self, username):
        return 3


def make():
    return BackupUseCases(None, Actions(), None, None, None, None, None, clock=None)


class RuleTests(unittest.TestCase):
    def test_line_counts(self):
        new = OLD.replace("192.0.2.1", "192.0.2.2") + "logging host 192.0.2.5\n"
        self.assertEqual(change_alert.line_counts(OLD, new), (2, 1))
        self.assertEqual(change_alert.line_counts(OLD, OLD), (0, 0))
        self.assertEqual(change_alert.line_counts("----------\n", "++ notice ++\n"), (1, 1))

    def test_a_secret_alone_counts_as_hidden(self):
        new = OLD.replace("Pub1ic", "N3wSecret")
        self.assertEqual(change_alert.line_counts(OLD, new), (0, 0))
        self.assertEqual(change_alert.what(0, 0), "only hidden values (password, key)")
        self.assertEqual(change_alert.what(2, 1), "+2 / -1 lines")

    def test_notice(self):
        self.assertIsNone(change_alert.notice(0, []))
        card = change_alert.notice(7, ["r1", "r2", "r1", "r3", "r4", "r5", "r6"])
        self.assertEqual((card["title"], card["detail"], card["severity"], card["count"]),
                         ("7 configuration changes to review", "r1, r2, r3, r4, r5 and 1 more", "warning", 7))
        self.assertEqual(change_alert.notice(1, ["r1"])["title"], "1 configuration change to review")


class UseCaseTests(unittest.TestCase):
    def test_review(self):
        self.assertEqual(make().review_change(1, "op")["name"], "r1")
        with self.assertRaises(NotFound):
            make().review_change(2, "op")
        self.assertEqual(make().review_all_changes("op"), 3)


if __name__ == "__main__":
    unittest.main()
