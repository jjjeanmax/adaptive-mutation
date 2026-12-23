import json
from unittest import TestCase

from attempts44 import COUNTS, summarize


class Attempts(TestCase):
    def test_runs_without_logs_do_not_borrow_from_other_runs(self):
        result = summarize([[1, 0, 0, 2], [0, 1, 2, 1]])
        self.assertEqual(result["pairs_by_run"], 2)
        self.assertEqual(result["wrong_pairs"], 0)
        self.assertEqual(result["attempts_falsely_covered"], 0)

    def test_two_nonempty_attempts_do_not_share_a_log(self):
        result = summarize([[2, 0, 0, 1]])
        self.assertEqual(result["pairs_by_run"], 4)
        self.assertEqual(result["pairs_by_run_and_attempt"], 2)
        self.assertEqual(result["wrong_pairs_with_own_archive"], 2)
        self.assertEqual(result["attempts_falsely_covered"], 0)

    def test_mixed_groups_against_explicit_join(self):
        # 1 означает наличие непустого архива у данной попытки.
        examples = [[1, 1, 0, 0], [1, 1, 0, 0], [0, 1]]
        pairs = [(r, i, j) for r, group in enumerate(examples)
                 for i in range(len(group)) for j, has in enumerate(group) if has]
        result = summarize([[2, 1, 1, 2], [1, 0, 1, 1]])
        self.assertEqual(result["pairs_by_run"], len(pairs))
        self.assertEqual(result["wrong_pairs"], sum(i != j for _, i, j in pairs))
        borrowed = [(r, i) for r, i, _ in pairs if not examples[r][i]]
        self.assertEqual(result["wrong_pairs_without_own_archive"], len(borrowed))
        self.assertEqual(result["attempts_falsely_covered"], len(set(borrowed)))

    def test_invalid_histograms(self):
        for rows in [[], [[0, 0, 0, 1]], [[1, 0, 0, 0]], [[0, -1, 1, 3]],
                     [[1, 0, 0, 1]] * 2, [[1.0, 0, 0, 1]], [[True, 1, 0, 1]]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                summarize(rows)

    def test_frozen_aggregates(self):
        result = summarize(json.loads(COUNTS.read_text(encoding="utf-8")))
        self.assertEqual(result["runs"], 2_325_727)
        self.assertEqual(result["attempts"], 2_358_149)
        self.assertEqual(result["pairs_by_run_and_attempt"], 562_877)
        self.assertEqual(result["pairs_by_run"], 589_475)
        self.assertEqual(result["wrong_pairs"], 26_598)
        self.assertEqual(result["attempts_falsely_covered"], 16_897)
