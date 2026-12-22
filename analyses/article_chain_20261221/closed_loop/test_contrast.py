from copy import deepcopy
from unittest import TestCase

import audit_contrast as a
import run_contrast as c
from contrast.allocation import schedule
from verify import reconcile


class Crossed(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = a.load()
        cls.rows = list(reconcile(cls.data,c.select))

    def test_blind_to_phase(self):
        for p, expected in [('G_use','aS'),('G_new','aE'),('G_obs','a0')]:
            for phases in ([],['q0'],['q1'],['q4','q5']):
                x = dict(valid=True, reason='outside', facts='reverse', phases=phases)
                self.assertEqual(c.select(p,x,345),expected)
                for k,v in [('valid', False),('reason','consistent'),('reason','absent')]:
                    self.assertEqual(c.select(p,dict(x,**{k:v}),345),'a0')
                with self.assertRaises((ValueError, AssertionError)):
                    c.select(p,x,345,'q1')

    def test_hidden_dependency_only(self):
        for seed in range(10):
            by_key = {}
            for r in schedule(seed):
                k = (r['policy'],r['extra'],r['block']//2)
                need = r['job']['need']
                block = by_key.setdefault(k,{})
                self.assertNotIn(need,block)
                block[need] = a.same_inputs(r,dict(answer=None))
            self.assertEqual(len(by_key),80)
            for pair in by_key.values():
                self.assertEqual(pair['e'],pair['s'])

    def test_detect_mismatched_mandate(self):
        d = dict(self.data)
        d['truth'] = deepcopy(d['truth'])
        d['truth'][1]['mandate'] = None
        with self.assertRaises(ValueError):
            a.contrasts(d,self.rows)

    def test_identical_actions_do_not_imply_identical_outcomes(self):
        x = a.contrasts(self.data,self.rows)
        self.assertEqual(len(x['pairs']),80)
        for t in x['pairs']:
            self.assertTrue(t['candidate_equal'] and t['admitted_equal'] and t['applied_equal'])
            if t['extra']:
                self.assertLessEqual(sum(t['joint']),1)
        for control, counts in [('G_new',(1,2,7)),('G_use',(3,4,3)),('oracle',(0,0,10))]:
            r = x['versus_controls'][control]
            self.assertEqual(tuple(r['extra'][k] for k in ('wins','losses','ties')),counts)
            self.assertEqual(r['ordinary']['ties'],10)
