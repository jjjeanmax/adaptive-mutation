"""Cross-checks for the sealed 250B replay without access to the private archive."""
from collections import Counter, defaultdict
import json
import unittest

import bounds250b as bounds
import score250b as b
from test_score250 import event


def inputs():
    return dict(plain=[event(use=60, done=61)], split=[event(use=55, done=56)],
                group=[event(sent=20)], prepared=[event(sent=10)])


REF = [(0, 0, 0, 0)]


class Decisions(unittest.TestCase):
    def test_arrival_equal_to_deadline(self):
        rows = b.summarize(inputs(), [20], REF, ['2/1'])
        self.assertEqual(rows['head_strict'], dict(n=1, gain=1, loss=0, both=0,
                                                   group=0, prepared=1))
        self.assertEqual(rows['head_local']['both'], 1)
        self.assertEqual(rows['head_confirmed']['prepared'], 0)
        self.assertEqual(rows['head_local_check']['both'], 1)

    def test_first_and_last(self):
        trace = [(1, 2, [0]*n) for n in (1, 2, 3)]
        self.assertEqual(b.ranks(trace, 0), ['1/1','2/1','2/2','3/1','3/2','3/3'])
        self.assertEqual(b.ranks(trace, 1), ['1/1','2/2','2/1','3/3','3/2','3/1'])
        self.assertNotIn('head_local', b.summarize(inputs(), [25], REF, ['3/2']))

    def test_use_after_expiration(self):
        flat = inputs()
        flat['prepared'] = [event(hold=False)]
        c = b.summarize(flat, [50], REF, ['3/1'])
        self.assertEqual(c['head_local']['loss'], 1)
        self.assertEqual(c['all_own']['prepared'], 0)

    def test_match_required(self):
        for j in range(5):
            flat = inputs()
            flat['prepared'][0][1][j] += 1
            with self.assertRaises(ValueError):
                b.summarize(flat, [50], REF, ['2/1'])

    def test_arm_mapping(self):
        pooled = defaultdict(lambda:defaultdict(Counter))
        clocks = defaultdict(lambda:defaultdict(list))
        result = b.grade('t', inputs(), [20], REF, [], set(), [], pooled, clocks)
        for arm, expected in (('prepared', 1), ('group', 0)):
            self.assertEqual(result[arm]['all']['strict'], expected)
            self.assertEqual(pooled['t/'+arm]['q0']['strict'], expected)
            self.assertEqual(clocks['t/'+arm]['receipt'], [10 if expected else 20])

    def test_bounds_no_double_count_and_no_pooling_for_pass(self):
        samples = [Counter(n=5, strict=4) for _ in range(6)]
        samples[0].update(n=1, strict_first_ideal=1)
        samples[1].update(strict=1)
        self.assertEqual(bounds.assess(samples, 'strict', 'measured'),
                         dict(correct=25, passed=False, missing=1))
        self.assertEqual(bounds.assess(samples, 'strict', 'first_ideal'),
                         dict(correct=26, passed=True, missing=0))
        samples[2]['excluded'] = 1
        self.assertFalse(bounds.assess(samples, 'strict', 'first_ideal')['passed'])


class SealedData(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tab = json.loads(b.OUT.read_bytes())
        cls.budget = json.loads(bounds.OUT.read_bytes())

    def test_receipt_digest(self):
        self.assertEqual(len(b.sealed()['records']), 384)
        self.assertEqual(b.digest(b.x.OUT), self.tab['records'])
        self.assertEqual(self.budget['records'], self.tab['records'])
        self.assertEqual(self.tab['records'],
                         '8d6e6a291ff3610a140ac20008c8437b5078da6f7041e1e23dbb32c6e136f62c')

    def test_pairs_by_phase_and_run(self):
        for t, pairs in self.tab['paired'].items():
            for metric in ('own','local','strict','confirmed','local_check'):
                for strata in ('head', 'all'):
                    p = pairs[strata+'_'+metric]
                    self.assertEqual(p['prepared']-p['group'], p['gain']-p['loss'])
                    self.assertEqual(p['both']+p['gain'], p['prepared'])
                    self.assertEqual(p['n'], 917 if strata=='head' else 6088)
            for arm in ('group','prepared'):
                g = self.tab['timing'][t+'/'+arm]
                for q in bounds.PHASES:
                    c = Counter()
                    for i in range(12):
                        c.update(self.tab['runs'][f'{i}/{t}'][arm].get(q, {}))
                    self.assertEqual(c, g[q])
                for field in ('n','strict','issued','excluded','used_excluded','local'):
                    self.assertEqual(sum(g[q][field] for q in bounds.PHASES), g['all'][field])

    def test_counterfactual_limits(self):
        s = self.budget['summary']
        for t,pairs in self.tab['paired'].items():
            if not t.endswith('/4096'):
                continue
            for m in ('local', 'strict'):
                def value(part, key='correct'):
                    return s[f'{t}/{m}/{part}'][key]
                def count(part):
                    return pairs[part]['prepared']
                self.assertEqual(value('measured'), count('all_'+m))
                self.assertEqual(value('first_ideal'), count('all_'+m)+
                                 count('head_own')-count('head_'+m))
                self.assertEqual(value('joint_ideal'), count('all_own')-
                                 count('1/1_own')+count('1/1_'+m))
                self.assertEqual(value('all_ideal'), count('all_own'))
                for field in ('correct','full_runs_passed'):
                    v = [value(k, field) for k in bounds.SCENARIOS]
                    self.assertEqual(v, sorted(v))
                self.assertEqual(value('measured','full_runs_passed'), 0)
                self.assertEqual(value('all_ideal','full_runs_passed'), 4)
        self.assertEqual(s['both_bursts/1/4096/strict/joint_ideal']['pooled_missing'], 328)


if __name__ == '__main__':
    unittest.main()
