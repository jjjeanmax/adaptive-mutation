"""Synthetic-only regression tests for 395Б."""
import json
import unittest

import numpy as np

if __package__:
    from .score395b import score, threshold
else:
    from score395b import score, threshold


KEY = (1, 2, 3, 4)


def sample(y, p, keys=None, folds=None, rarity=None):
    n = len(y)
    p = np.asarray(p)
    return score(y, keys if keys is not None else [KEY] * n,
                 folds if folds is not None else np.zeros(n), {"m": p},
                 {"m": np.where(np.isnan(p), -1, p >= .5)}, p if rarity is None else rarity)


class TestScore(unittest.TestCase):
    def test_validation_brute_force(self):
        rng = np.random.default_rng(395)
        for n in range(2, 102):
            y = np.r_[0, 1, rng.integers(2, size=n - 2)]
            p = rng.integers(9, size=n) / 8
            options = [(int((p[y == 1] >= v).sum()), v) for v in set(p)
                       if 20 * (p[y == 0] >= v).sum() <= (y == 0).sum()]
            self.assertEqual(threshold(y, p), max(options, default=(0, 2.))[1])
        self.assertEqual(threshold([1] + [0]*20, [.9, .9] + [.8]*19), .9)
        self.assertEqual(threshold([0, 1], [.8, .8]), 2.)
        self.assertEqual(threshold([1, 1], [.3, .7]), 2.)

    def test_groups_and_equal_case_weights(self):
        # The hash order for 0..4 is 1,2,0,3,4. The first pair must be (1,2).
        keys = [KEY]*4 + [(2, 3, 4, 5)]*3 + [None]*2
        y = [0, 1, 0, 0, 1, 0, 1, 0, 1]
        p = [.95, .7, .1, .9, .3, .3, .2, .2, .8]
        s = sample(y, p, keys, rarity=[.95,.7,np.nan,.9,.3,.3,.2,.2,.8])["all"]
        m = s["m"]["pairs"]
        # The second pair is (6,5). For all comparisons include case 4 too.
        self.assertEqual([m[k] for k in ("matched","wins","ties","both_correct")], [2,1,0,1])
        self.assertEqual([m["cases"],m["comparisons"]], [3,5])
        self.assertAlmostEqual(m["all_win_rate"], 1/9)
        self.assertAlmostEqual(m["all_tie_rate"], 1/3)
        self.assertEqual(s["rarity"]["pairs"]["matched"], 1)
        self.assertEqual(s["m"]["n"], 9)

    def test_no_cross_fold_or_short_history(self):
        r = sample([1, 0, 1, 0], [.99,.01,.95,.05], [KEY,KEY,None,None], [0,1,2,2])
        self.assertEqual(set(r), {"all","0","1","2"})
        self.assertEqual(r["all"]["m"]["pairs"]["matched"], 0)
        self.assertTrue(r["all"]["m"]["passes_confident"])
        self.assertIsNone(r["1"]["m"]["ap"])
        json.dumps(r, allow_nan=False)

    def test_ap_ece_complete_ties_and_abstention(self):
        m = sample([0, 1]*10, [.1]*20)["all"]["m"]
        self.assertEqual(m["ap"], .5)
        self.assertAlmostEqual(m["brier"], .41)
        self.assertAlmostEqual(m["ece"], .4)
        self.assertEqual(m["ece_bins"], 1)
        self.assertEqual(m["confident"], [[0,10,0],[0,10,0]])
        self.assertEqual(m["pairs"]["ties"], 10)
        self.assertFalse(m["passes_confident"])
        self.assertIsNone(m["precision"])
        m = sample([1,0,1,0], [.8,.8,.2,.1])["all"]["m"]
        self.assertAlmostEqual(m["ap"], (.5 + 2/3)/2)
        self.assertAlmostEqual(m["ece"], (.6+.8+.1)/4)
        self.assertEqual((m["tp"],m["fp"]), (1,1))

    def test_partial_archive_and_invalid_inputs(self):
        r = sample([0, -1, 1], [.1,np.nan,.8], folds=[0,1,0])
        self.assertEqual(set(r), {"0","all"})
        self.assertEqual(r["all"], r["0"])
        self.assertTrue(r["0"]["m"]["passes_binary"])
        self.assertFalse(r["0"]["m"]["passes_confident"])
        for y, p, f in [([1,-1], [.8,np.nan], [0,0]), ([1,0], [.8,np.nan], [0,1]),
                        ([1,-1], [.8,.2], [0,1]), ([1,0], [.8,.2], [0,5])]:
            with self.assertRaises(ValueError):
                sample(y, p, folds=f)
        with self.assertRaises(ValueError):
            threshold([1, 0], [1., 1.01])
        with self.assertRaises(ValueError):
            sample([1,0], [.8,.3], [(1,2,3), None])


if __name__ == "__main__":
    unittest.main()
