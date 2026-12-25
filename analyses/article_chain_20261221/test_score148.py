from pathlib import Path
import json
import unittest

import context148 as ctx
import score148 as score

HERE = Path(__file__).resolve().parent


class TestContextComparison(unittest.TestCase):
    def test_tenth_is_not_a_lost_current_observation(self):
        a = ctx.pc.Observation(('s',), frozenset({'x'}))
        b = ctx.pc.Observation(('s',), frozenset())
        records = [(0, i, b) for i in range(1, 10)] + [(0, 10, a), (1, 11, a)]
        keys, codes = ctx.extract({4: records[::-1]})
        self.assertEqual(codes[4, 10], (1, 1, 1, 1))
        self.assertEqual(codes[4, 11], (2, 1, 1, 1))
        self.assertEqual(len(keys), 11)

    def test_never_use_held_out_grades(self):
        for org in (3, 4):
            with self.assertRaises(ValueError):
                ctx.fit({(org, 0): 1}, {}, {})

    def test_threshold_support(self):
        sig = ('a',)
        model = {sig: [2, 39]}, [10, 100], ({}, {}, {(sig, 2): [2, 19], (sig, 3): [19, 20]})
        p, g = ctx.predict(sig, (3, 2, 1, 1), model)
        self.assertEqual(p[3:5], [(19, 20, True), (2, 39, False)])
        self.assertEqual(g, [2, 3, 3, 3])
        self.assertEqual(ctx.predict(('z',), (0, 0, 0, 0), model)[0][0], (10, 100, False))

    def test_no_other_organization_or_other_signature(self):
        keys = {(3, 1): 's', (3, 2): 's', (3, 3): 't', (4, 1): 's'}
        labels = {k: int(k == (3, 1)) for k in keys}
        rates = {k: (labels[k], 1, True) for k in keys}
        out = score.pairs(labels, keys, {'rate': rates})
        self.assertEqual(out['total'], 1)
        self.assertEqual(out['models']['rate']['both_strict'], 1)

    def test_cartesian_not_matching(self):
        keys = {(3, i): 's' for i in range(5)}
        labels = {k: int(k[1] < 2) for k in keys}
        rates = dict(zip(keys, ((1, 2), (0, 1), (2, 4), (0, 1), (1, 3))))
        stats = score.pairs(labels, keys, {'p': rates})
        self.assertEqual(stats['total'], 6)
        self.assertEqual(stats['models']['p'],
                         dict(higher=2, lower=2, equal=2, both_half=2, both_strict=0))
        self.assertEqual(ctx.base.groups_report(ctx.base.group_counts(labels, keys))['pairs'], 2)

    def test_changed_case_counts(self):
        subset = {1: 1, 2: 1, 3: 0}
        out = score.decisions({1: 1, 2: 3, 3: 3}, subset, {1: 3, 2: 1, 3: 1})
        self.assertEqual(out['new_tp'], 1)
        self.assertEqual(out['new_bp'], 0)
        self.assertEqual(out['lost_correct'], 1)

    def test_independent_computation(self):
        cross = json.loads((HERE / 'crosscheck148.json').read_bytes())
        self.assertEqual(cross['sha256'], ctx.base.SHA)
        report = json.loads(score.FILE.read_bytes())
        for part in ('fit', 'control', 'test', 'all'):
            ref = cross['groups'][part]
            data = report[part]
            self.assertEqual(data['groups']['base']['pairs'], ref['pairs']['before'])
            self.assertEqual(data['groups']['context']['pairs'], ref['pairs']['after'])
            for name, row in zip(('bp', 'tp', 'fp'), data['levels']['context'], strict=True):
                self.assertEqual([row.get(str(i), 0) for i in range(4)], ref['categories'][name])

    def test_published_counts(self):
        report = json.loads(score.FILE.read_bytes())
        lock = json.loads(ctx.LOCK.read_bytes())
        for side in ('control', 'test'):
            r = report[side]
            self.assertEqual(lock['counts'][side], r['cases'])
            for counts in r['pairs']['models'].values():
                self.assertEqual(sum(counts[x] for x in ('higher', 'lower', 'equal')),
                                 r['pairs']['total'])
                self.assertLessEqual(counts['both_strict'], counts['both_half'])
            for metric in r['metrics'].values():
                self.assertEqual(sum(metric['decisions']['tp']), metric['tp'])
                self.assertEqual(sum(metric['decisions']['bp']), metric['n'] - metric['tp'])
                self.assertEqual(sum(x[0] for x in metric['bins']), metric['n'])
            for data in r['loss'].values():
                self.assertEqual(data['announced']['new_tp'] + data['announced']['new_bp'], 0)
