import json
from pathlib import Path
import unittest

import capture226 as capture
import score226 as score


class Comparison(unittest.TestCase):
    def test_strict_cut_and_equal_timestamp(self):
        day = capture.ref.DAY
        history = [(0, (1, 0), (1,), ("a",), True),
                   (1, (1, 1), (1,), ("a",), False)]
        data = {(1, i): (day + stamp, None, (1,), ()) for i, stamp in
                [(1, 0), (2, 1), (3, 1), (4, 2)]}
        obs = {k:(("a",), ()) for k in data}
        out = list(capture.predict(history, data, obs, 1))
        self.assertEqual([x.matched_counts for _, x in out], [(0, 0), (1, 1), (1, 1), (1, 2)])

    def test_bound_and_crosscheck(self):
        here = Path(__file__).parent
        check = json.loads((here / "check226.json").read_bytes())
        result = json.loads((here / "score226.json").read_bytes())
        self.assertIsNone(result["phase_accuracy"])
        self.assertFalse(result["passed"])
        self.assertEqual(sum(result["cases"].values()), 723548)
        for group in result["lag"].values():
            for name, pair in group["pairs"].items():
                row = pair["bounds"]
                n = row["n"]
                self.assertEqual(row["needed"], (4*n+4)//5 - n//20)
                self.assertEqual(check[name], dict(n=n, **{k:row["different"][k]
                                 for k in check[name] if k != "n"}))
                for variant in ("local", "detailed"):
                    self.assertEqual(sum(pair[variant]["stable"].values()), n)
                    self.assertEqual(sum(pair[variant]["forced"].values()), n)
                    for counts in pair[variant]["tables"].values():
                        self.assertEqual(sum(counts.values()), n)
            self.assertEqual(group["changes"]["BP"]["missing_unknown"], 346286)

    def test_empty_pairs_are_unverified(self):
        self.assertFalse(any(score.pair_counts([], {}, 0)["passed"].values()))
