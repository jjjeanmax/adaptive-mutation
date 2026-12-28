"""Recount decisions from the sealed per-run archive, not from headline totals."""
import unittest
import score262 as s
from format262 import extend_rules


class TestArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = s.read()
        cls.report = s.summary(cls.raw)

    def test_integer_thresholds(self):
        self.assertTrue(s.passes([[20, 16, 1]]))
        self.assertFalse(s.passes([[21, 16, 1]]))
        self.assertFalse(s.passes([[19, 16, 1]]))

    def test_runs_and_pairs(self):
        raw = self.raw
        keys = [k for k in raw['gates'] if k.endswith('/joint') and not k.startswith('clean/')]
        self.assertEqual(len(keys), 48)
        for k in keys:
            self.assertEqual(len(raw['per_run'][k]), 4)
            for run in raw['per_run'][k]:
                self.assertEqual(len(run), 6)
                for n, hits, excluded in run:
                    self.assertTrue(n > 0 and hits/n >= .8 and excluded/n <= .05)
            self.assertEqual(raw['calls'][k]['all']['n'], 6088)
            self.assertEqual(raw['calls'][k]['all']['loss'], 0)
            self.assertEqual(raw['changes'][k]['new_previous'], 0)
        failed = sorted(k for k in keys if raw['gates'][k][-1] != 1)
        self.assertEqual(failed, ['both_bursts/15000/joint', 'both_single/20000/joint'])
        for k in failed:
            self.assertGreater(raw['changes'][k]['pairs_lost_259'], 0)

    def test_baselines(self):
        for arm, expected in [('previous', (14, 26)), ('joint', (16, 30)),
                              ('untrusted', (0, 0)), ('common_fault', (0, 0))]:
            self.assertEqual(tuple(sum(row[-1] for k, row in self.raw['gates'].items()
                                       if k.endswith('/'+arm) and s.batch(k.rsplit('/',1)[0]) == group)
                                   for group in ('initial','additional')), expected)

    def test_exclusions_not_ambiguity(self):
        raw = self.raw['calls']['both_bursts/0/joint']
        self.assertEqual((raw['all']['correct'], raw['all']['excluded'],
                          raw['all']['ambiguous']), (5811, 26, 251))
        self.assertEqual([raw['pair_q3'][k] for k in ('correct','n')], [1, 3])
        self.assertEqual(sum(raw['q'+str(i)]['correct'] for i in range(6)), 5811)

    def test_rules(self):
        def row(n=6, families=3, value=False):
            return n, set(range(families)), {value}
        base = {('GET', 8): row(), ('POST', 8): row()}
        self.assertEqual(len(extend_rules({},base,base)), 2)
        for changed in (row(3), row(families=2), row(value=True), None):
            new = dict(base)
            new['GET', 8] = changed
            self.assertEqual(extend_rules({},base,new), {})
            self.assertEqual(extend_rules({},new,base), {})
        prior = {('POST', 8): (False, 1)}
        self.assertEqual(extend_rules(prior,base,base)['POST',8], (False,1))
        self.assertEqual(len(prior), 1)
