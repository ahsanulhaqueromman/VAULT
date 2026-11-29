"""Backup Jobs page: a finished job's results -> its summary (domain/backups/job_summary.py)."""
import unittest

from domain.backups.job_summary import summarize


class JobSummaryTests(unittest.TestCase):
    def test_counts_average_problems_and_retry_list(self):
        results = [
            {"device_id": 1, "status": "SUCCESS", "secs": 4},
            {"device_id": 2, "status": "UNCHANGED", "secs": 2},
            {"device_id": "3", "ip": "10.0.0.3", "status": "FAILED", "message": "timeout", "name": "sw3"},
            {"device_id": 4, "ip": "10.0.0.4", "status": "CANCELLED"},
            {"device_id": 5, "status": "weird"},           # an unknown status counts as a failure
            "not a row",
        ]
        s = summarize(results)
        self.assertEqual(s["counts"], {"SUCCESS": 1, "UNCHANGED": 1, "FAILED": 2, "CANCELLED": 1})
        self.assertEqual(s["avg_device_s"], 3.0)
        self.assertEqual(s["failed_ids"], [3, 5])          # "Retry these devices": FAILED only, not CANCELLED
        self.assertEqual([p["name"] for p in s["problems"]], ["sw3", "10.0.0.4", ""])

    def test_problem_list_is_capped_and_messages_cut(self):
        s = summarize([{"device_id": i, "status": "FAILED", "message": "x" * 1000} for i in range(30)])
        self.assertEqual((len(s["problems"]), len(s["failed_ids"])), (20, 30))
        self.assertEqual(len(s["problems"][0]["message"]), 300)

    def test_nothing_finished(self):
        self.assertEqual(summarize(None), {"counts": {"SUCCESS": 0, "UNCHANGED": 0, "FAILED": 0, "CANCELLED": 0},
                                           "avg_device_s": None, "problems": [], "failed_ids": []})


if __name__ == "__main__":
    unittest.main()
