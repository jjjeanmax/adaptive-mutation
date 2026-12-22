"""Offline checks for exact windows and GitHub event times."""
import json
import unittest

import shimmer_check as sc


class Shimmer(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((sc.HERE / "merges.json").read_text(encoding="utf-8"))

    def test_projected_counts(self):
        result = sc.audit(self.data)
        self.assertEqual(result["reported"], dict(n=14, peak=14, age_sec=[4792, 81795, 150129]))
        self.assertEqual(result["previous"], dict(n=115, peak=6, age_sec=[129, 26685, 199883]))
        self.assertEqual(result["additional"], dict(n=0, peak=0, age_sec=None))
        self.assertEqual(result["event_lag_sec"], {"closed": {0: 11, 1: 3}, "merged": {0: 13, 1: 1}})
        self.assertEqual(result["report_delay_sec"], 1884)

    def test_inclusive_and_repeated_times(self):
        rows = [[1, sc.FIRST, sc.FIRST], [2, sc.FIRST, sc.FIRST], [3, sc.FIRST, sc.LAST]]
        self.assertEqual(sc.measure(rows)["peak"], 3)
        rows[-1][-1] = "2026-01-08T14:21:25Z"
        self.assertEqual(sc.measure(rows)["peak"], 2)

    def test_additional_merge_not_control(self):
        self.data["merges"].append([123456, sc.FIRST, sc.FIRST])
        result = sc.audit(self.data)
        self.assertEqual((result["additional"]["n"], result["previous"]["n"]), (1, 115))

    def test_missing_or_duplicate(self):
        self.data["outcomes"].pop()
        with self.assertRaisesRegex(ValueError, "multiplicity"):
            sc.audit(self.data)
        self.data["merges"].append(self.data["merges"][0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            sc.audit(self.data)

    def test_search_projection_and_week_boundary(self):
        def item(n, t):
            return dict(number=n, created_at=t, state="closed", pull_request=dict(merged_at=t),
                        repository_url="https://api.github.com/repos/"+sc.REPO, body="opaque")
        day = "2026-01-01T14:17:12Z"
        sample = dict(total_count=2, incomplete_results=False,
                      items=[item(1, day), item(2, "2026-01-01T14:17:11Z")])
        self.assertEqual(sc.search(lambda *a, **k: sample), [[1, day, day]])
        sample["incomplete_results"] = True
        with self.assertRaisesRegex(ValueError, "incomplete"):
            sc.search(lambda *a, **k: sample)

    def test_age_order(self):
        with self.assertRaisesRegex(ValueError, "negative"):
            sc.measure([[1, sc.LAST, sc.FIRST]])


if __name__ == "__main__":
    unittest.main()
