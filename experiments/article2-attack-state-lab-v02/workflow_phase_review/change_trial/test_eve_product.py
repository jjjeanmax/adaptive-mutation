"""Regression checks for prefix isolation, value checks, overlap and observation losses."""
from copy import deepcopy
import unittest

from . import eve_product_score as score, eve_product as trial
from ..task_product import estimate, ROLES, compatible


class ProductTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = score.load('b')
        cls.report = score.score()

    def sample(self):
        row = self.data['predictions'][0]
        ident = {k:row[k] for k in trial.blind.SCOPE}
        relevant = [c for c in self.data['calls'] if c['reply'].get('operation')==row['operation']]
        grant, = [c for c in relevant if c['peer']=='registry']
        reads = [c for c in relevant if c['peer']=='reader' and c['reply']['op']=='deliver']
        writes = [c for c in relevant if c['peer']=='consumer']
        prefix, scope = trial.inputs(list(zip(reads,writes))[:2],grant)
        return ident, deepcopy(prefix), scope, row['tick_ns']

    def test_operating_points(self):
        totals = self.report['all']['overall']
        for k, wanted in zip(score.METHODS, (324,540,756,432,0), strict=True):
            self.assertEqual(totals['live'][k]['current_correct'], wanted)
        self.assertEqual(totals['live']['forced']['excluded'],216)
        self.assertEqual(totals['live']['scoped']['excluded'],0)
        self.assertEqual(totals['offline']['missed_extra_both']['excluded'],432)
        self.assertEqual(totals['offline']['robust_both']['excluded'],0)
        self.assertEqual(totals['offline']['neighbor']['ambiguous'],972)
        for block,roles in [('a',ROLES),('b',('q5',)),('c',('q3',))]:
            for role, result in self.report['blocks'][block]['by_role'].items():
                stats = result['live']['scoped']
                self.assertEqual(stats['current_correct'],108 if role in roles else 0)
                self.assertEqual(stats['excluded'],0)

    def test_timing_and_identity(self):
        ident, events, scope, t = self.sample()
        self.assertEqual(estimate(ident,events,scope,t,score.TTL),self.data['predictions'][0]['estimate'])
        for bad in (dict(scope,version=True),dict(scope,task='foreign'),dict(scope,width=False),
                    dict(scope,slot='other'),dict(scope,available_ns=t),{},None):
            self.assertEqual(estimate(ident,events,bad,t,score.TTL)['scoped'],list(ROLES))
        t = events[-1][1]['arrived_ns']
        self.assertEqual(estimate(ident,events,scope,t,score.TTL)['observed'],[])
        self.assertEqual(estimate(ident,events,scope,t+1,1)['observed'],[])

    def test_wrong_bytes_same_size_and_duplicates(self):
        ident, events, scope, t = self.sample()
        for change in (lambda xs:['ff'*(len(s)//2) for s in xs], lambda xs:xs+xs, lambda xs:[]):
            forged = deepcopy(events)
            for _, write in forged:
                write['reply']['products']=change(write['reply']['products'])
            result = estimate(ident,forged,scope,t,score.TTL)
            self.assertEqual(result['observed'],[])
            self.assertFalse(result['automatic_defender_action_authorized'])

    def test_missing_truth_outcomes_cannot_influence_predictions(self):
        data = {k:v for k,v in self.data.items() if k!='truth'}
        rows = score.replay(data,4)
        self.assertEqual(len(rows),324)
        self.assertTrue(all('label' not in row for row in rows))
        self.assertTrue(all(len(row['phases'])==6 for row in rows))

    def test_hidden_use(self):
        self.assertEqual(compatible({4}, (4,)), ['q0','q3'])
        self.assertEqual(compatible({4,16}, (4,)), ['q5'])
        self.assertEqual(compatible({4,16}, (16,)), ['q3'])
        self.assertEqual(compatible({4,16}, (0,)), [])
        self.assertEqual(compatible({4,16}), ['q3','q5'])
        self.assertEqual(compatible({0}, (0,), lossy=True), list(ROLES))

    def test_edited_forecast_rejected(self):
        data = dict(self.data,predictions=deepcopy(self.data['predictions']))
        data['predictions'][0]['estimate']['phases'] = ['q0']
        with self.assertRaises(ValueError):
            score.replay(data,4)
