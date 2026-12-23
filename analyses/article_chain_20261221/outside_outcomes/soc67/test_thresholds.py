"""Independent finite enumerations for the GUIDE histogram limits."""
from fractions import Fraction
from itertools import combinations_with_replacement, product
import json
import unittest

import thresholds as t


class ExactLimits(unittest.TestCase):
    def test_orders_within_bins(self):
        # Exhaust all binary sequences at each length and all ways to split
        # them into three ordered bins. 0 denotes TP, 1 denotes BP.
        grouped = {}
        for length in range(2, 7):
            for seq in product((0, 1), repeat=length):
                for left, right in combinations_with_replacement(range(length+1), 2):
                    chunks = seq[:left], seq[left:right], seq[right:]
                    cells = tuple((s.count(0), s.count(1)) for s in chunks)
                    grouped.setdefault(cells, set()).add(seq)
        for cells, seqs in grouped.items():
            for side in (0, 1):
                for budget in range(3):
                    best = max(sum(y == side for y in part)
                               for seq in seqs for i in range(len(seq)+1)
                               for part in [seq[:i] if side else seq[i:]]
                               if part.count(1-side) <= budget)
                    self.assertEqual(t.one_tail(cells, side, budget)["upper"], best)
            counts = [sum(x == 1 and y == 0 for i, x in enumerate(seq) for y in seq[i+1:])
                      for seq in seqs]
            observed = t.ordered_pairs(cells, 0, 0, 0, 0)
            self.assertEqual((observed["lower"], observed["upper"]), (min(counts), max(counts)))

    def test_required_strict_pairs_even_with_ties(self):
        # Three ordered score levels: BP, undecided, TP. All records of
        # one score have the same decision. Include nonzero error allowances.
        for a, b in product(range(2, 6), repeat=2):
            for g, c in product(range(1, a), range(1, b)):
                required = t.ordered_pairs([(a, b)], g, c, 1, 1)["required"]
                actual = min(sum(p > n for p in pos for n in neg)
                             for pos in combinations_with_replacement(range(3), a)
                             if pos.count(2) >= g and pos.count(0) <= 1
                             for neg in combinations_with_replacement(range(3), b)
                             if neg.count(0) >= c and neg.count(2) <= 1)
                self.assertEqual(actual, required)

    def test_inclusive_edges_and_empty_intervals(self):
        # numerator / 20 with TP first in each pair of tied labels
        scores = [0, 1, 1, 2, 9, 10, 18, 19, 19, 20]
        data = {"bins": [{"tp": 0, "n": 0, "sum_p": 0} for _ in range(10)],
                "n": 10, "hard": dict(true_positive=2, false_positive=3,
                                      true_negative=2, false_negative=3),
                "selective": dict(tp_as_bp=2, bp_as_bp=1, tp_as_tp=1, bp_as_tp=2,
                                  tp_as_both=2, bp_as_both=2)}
        for i, numerator in enumerate(scores):
            row = data["bins"][min(9, numerator // 2)]
            row["n"] += 1
            row["tp"] += i % 2 == 0
            row["sum_p"] += numerator / 20
        data["ece10"] = sum(abs(r["sum_p"]-r["tp"]) for r in data["bins"]) / 10
        result = t.histogram(data, 5, 5)
        self.assertEqual(result[:3], [(2, 1), (0, 0), (0, 1)])
        self.assertEqual(result[-2:], [(1, 0), (1, 2)])
        data["selective"].update(tp_as_bp=3, tp_as_both=1)
        with self.assertRaises(ValueError):
            t.histogram(data, 5, 5)

    def test_boundary_and_integer_rounding(self):
        cells = [(1, 19), (1, 1), (18, 0)]
        result = t.limits(cells)
        self.assertFalse(result["ruled_out"])
        self.assertEqual(result["TP"]["before"], 19)
        self.assertEqual(result["TP"]["upper"], 20)
        self.assertEqual(result["BP"]["upper"], 20)
        result = t.limits([(1, 18), (1, 1), (19, 0)])
        self.assertEqual((result["TP"]["other_error_budget"], result["TP"]["required"]),
                         (0, 17))
        self.assertTrue(t.limits([(10, 0), (0, 10)])["ruled_out"])
        with self.assertRaises(ValueError):
            t.limits([(0, 10)])

    def test_calibration_vs_full_grid(self):
        # Per-cell sizes 1 or 2 imply a median breakpoint at 0, 1/2 or 1.
        grid = [Fraction(i, 4) for i in range(5)]
        choices = [(0, 1), (1, 0), (1, 1), (0, 2), (2, 0)]
        for cells in product(choices, repeat=3):
            optimum = min(sum(abs((a+b)*v-a) for (a, b), v in zip(cells, values))
                          for values in combinations_with_replacement(grid, 3))
            self.assertEqual(t.calibration_floor(cells), optimum / sum(map(sum, cells)))
        self.assertEqual(t.calibration_floor([(1, 0), (0, 0), (0, 1)]), Fraction(1, 2))

    def test_published_limits(self):
        result = t.calculate()
        self.assertEqual(result, json.loads((t.HERE / "bounds.json").read_bytes()))
        for split in t.SPLITS:
            self.assertEqual(set(result[split]), {"baseline", *t.LEVELS})
            for limits in result[split].values():
                for grade in ("TP", "BP"):
                    side = limits[grade]
                    self.assertLessEqual(side["errors_before"], side["other_error_budget"])
                    self.assertGreater(side["errors_with_whole_bin"], side["other_error_budget"])
                    self.assertLess(side["upper"], side["required"])
                counts = limits["strict_pairs"]
                self.assertLess(counts["upper"], counts["required"])
        self.assertEqual(result["Private"]["evidence"]["strict_pairs"]["upper"], 570797212)
        self.assertEqual(result["all"]["evidence"]["strict_pairs"]["required"], 8157079692)


if __name__ == "__main__":
    unittest.main()
