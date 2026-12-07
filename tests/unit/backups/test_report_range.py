"""Change Reports: the month range the page opens with (repStartRange in presentation/static/js/pages/reports.js).

The page remembers the last range in the browser. A remembered range that ended at "this month" must move
forward when a new month starts, or a backup saved in the new month (for example one taken by "Backup on
configuration change") is outside the report. The function is run with Node; the test is skipped without it.
"""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

JS = Path(__file__).resolve().parents[3] / "presentation" / "static" / "js" / "pages" / "reports.js"
NODE = shutil.which("node")


def _function_source():
    text = JS.read_text(encoding="utf-8")
    start, end = text.index("/* repStartRange: begin */"), text.index("/* repStartRange: end */")
    return text[start:end]


def start_range(saved, this_month):
    script = (_function_source() + "\nprocess.stdout.write(JSON.stringify(repStartRange("
              + json.dumps(saved) + "," + json.dumps(this_month) + ")));")
    out = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30, check=True)
    return json.loads(out.stdout)


@unittest.skipUnless(NODE, "Node.js is not installed")
class ReportStartRangeTests(unittest.TestCase):
    def test_nothing_saved_gives_the_last_three_months(self):
        self.assertEqual(start_range(None, "2026-12"), {"from": "2026-10", "to": "2026-12"})

    def test_range_up_to_last_month_moves_into_the_new_month(self):
        # saved in November as Sep..Nov ("up to now"); opened on 07 Dec 2026 it must include December
        saved = {"from": "2026-09", "to": "2026-11", "at": "2026-11"}
        self.assertEqual(start_range(saved, "2026-12"), {"from": "2026-10", "to": "2026-12"})

    def test_moves_across_a_year(self):
        saved = {"from": "2026-11", "to": "2026-12", "at": "2026-12"}
        self.assertEqual(start_range(saved, "2027-02"), {"from": "2027-01", "to": "2027-02"})

    def test_same_month_keeps_the_choice(self):
        saved = {"from": "2026-01", "to": "2026-12", "at": "2026-12"}
        self.assertEqual(start_range(saved, "2026-12"), {"from": "2026-01", "to": "2026-12"})

    def test_a_chosen_past_range_is_kept(self):
        saved = {"from": "2026-03", "to": "2026-05", "at": "2026-11"}
        self.assertEqual(start_range(saved, "2026-12"), {"from": "2026-03", "to": "2026-05"})

    def test_old_entry_without_month_saved_gets_the_default(self):
        # stored by the earlier page: {from, to} only; it froze the range at November
        self.assertEqual(start_range({"from": "2026-09", "to": "2026-11"}, "2026-12"),
                         {"from": "2026-10", "to": "2026-12"})

    def test_bad_or_future_entries_get_the_default(self):
        for saved in ({"from": "x", "to": "2026-11", "at": "2026-11"},
                      {"from": "2026-11", "to": "2026-09", "at": "2026-11"},
                      {"from": "2026-11", "to": "2027-01", "at": "2027-01"}):
            self.assertEqual(start_range(saved, "2026-12"), {"from": "2026-10", "to": "2026-12"})


if __name__ == "__main__":
    unittest.main()
