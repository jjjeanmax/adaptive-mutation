from pathlib import Path
from runpy import run_path
import unittest


check = run_path(str(Path(__file__).with_name("compare.py")))


class ApprovalControl(unittest.TestCase):
    def setUp(self):
        self.data = check["load"]()

    def test_denominators(self):
        self.assertEqual(len(self.data["pulls"]), 27)
        self.assertEqual(len(self.data["approvals"]), 6)
        self.assertEqual(len(self.data["merges"]), 17)
        summary = check["compare"](self.data)["summary"]
        rows = [(r["own"], len(r["foreign_on_list"]), len(r["foreign_off_list"]),
                 len(r["no_match"])) for r in summary.values()]
        self.assertEqual(rows, [(2, 11, 2, 2), (2, 5, 2, 8), (4, 0, 0, 13)])
        self.assertEqual(summary["same_pull"]["no_match"], self.data["listed_in_171"])

    def test_status_matches_but_wrong_pull(self):
        rows = check["compare"](self.data)["selected_pull"]
        self.assertEqual(rows[166], {"same_author": 150, "since_open": 150, "same_pull": 166})
        self.assertEqual(rows[130], {"same_author": 135, "since_open": 135, "same_pull": 130})

    def test_future_withdrawal_and_equal_time(self):
        pulls, reviews = check["history"](self.data)
        choose = check["select"]
        stamp = check["utc"]
        self.assertIsNone(choose(pulls, reviews, 135, stamp("2026-11-25T10:43:23Z"))["same_pull"])
        self.assertEqual(choose(pulls, reviews, 135, stamp("2026-11-26T14:27:36Z"))["same_pull"], 135)
        self.assertIsNone(choose(pulls, reviews, 135, stamp("2026-11-26T14:27:37Z"))["same_pull"])

    def test_closed_task_not_reused(self):
        rows = check["compare"](self.data)["selected_pull"]
        self.assertEqual(rows[132]["since_open"], 135)  # 143 closed before use
        self.assertIsNone(rows[167]["same_author"])

    def test_posthoc_labels_cannot_change_association(self):
        original = check["compare"](self.data)["selected_pull"]
        self.data["listed_in_171"] = []
        self.assertEqual(check["compare"](self.data)["selected_pull"], original)


if __name__ == "__main__":
    unittest.main()
