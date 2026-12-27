from collections import Counter, defaultdict
from itertools import product
import json
import unittest

import order222c as o
import score222c as s


class Audit(unittest.TestCase):
    def test_accuracy_and_retention_limits(self):
        self.assertEqual(o.count_at_risk(-1,[1]),0)
        self.assertIsNone(o.count_at_risk(10,[6,4]))
        self.assertEqual(o.count_at_risk(9,[4,6,0]),2)
        self.assertEqual(o.count_at_risk(0,[0,1]),1)

    def test_changing_instant_has_one_cut_not_independent_row_choices(self):
        blocks = [[(3,5,8),(3,5,32)],[(5,3,32)],[(2,3,63),(2,3,4)]]
        cuts = [1,1,0]
        losses = [o.losses_at_cut(b,['before']*c+['after']*(len(b)-c))
                  for b,c in zip(blocks,cuts,strict=True)]
        def direct(choices, q, j):
            selected = [mask for block,cut in zip(blocks,choices,strict=True)
                        for i,(before,after,mask) in enumerate(block)
                        if (before if i<cut else after)==q]
            n = len(selected)
            if j:
                return n-20*sum(not x&1<<q for x in selected)
            return 5*selected.count(1<<q)-4*n
        for q,j,extra in product(range(6),range(2),range(-1,43)):
            changes = [sum(a!=b for a,b in zip(cuts,choices,strict=True))
                       for choices in product(*(range(len(b)+1) for b in blocks))
                       if direct(choices,q,j)+extra<0]
            self.assertEqual(min(changes,default=None),
                             o.count_at_risk(direct(cuts,q,j)+extra,[v[2*q+j] for v in losses]))

    def test_unordered_group_rejected(self):
        with self.assertRaises((ValueError,RuntimeError,AssertionError)):
            o.losses_at_cut([(1,2,2)]*2,['after','before'])

    def test_tied_return_and_completed_task_excluded_from_time_budget(self):
        refs = [(3,3,'agent',3,2,True,3,2,(),3),(3,3,'agent',3,2,True,3,2,(),3),
                (4,5,'agent',3,3,False,3,2,(),6)]
        stats = defaultdict(Counter)
        o.measure(refs,['before','after','apart'],[4,8,8],stats,[[] for _ in range(12)])
        self.assertEqual([stats[q]['correct'] for q in (2,3)],[1,2])
        self.assertEqual([stats[q]['positive_margin'] for q in (2,3)],[0,1])

    def test_frozen_predictions_and_independent_totals(self):
        doc = json.loads(s.SEAL.read_bytes())
        self.assertEqual(s.verify_or_write(s.SEAL,doc,False),s.LOCK)
        self.assertEqual(doc['pins'],s.f.pins())
        self.assertTrue(doc['renumbered'])
        self.assertEqual(len(doc['jobs']),60)
        sample = next(iter(doc['jobs'].values()))
        with self.assertRaises((ValueError,RuntimeError,AssertionError)):
            s.decode([sample[0],sample[1]+1,sample[2]])
        raw = json.loads((s.HERE/'score222c.json').read_bytes())
        diag = json.loads((s.HERE/'order222c.json').read_bytes())
        self.assertEqual(raw['predictions'],diag['predictions'])
        self.assertEqual(diag['order']['before'],98)
        self.assertEqual(diag['order']['after'],7)
        for mode in s.MODES:
            for name in s.METHODS:
                k = mode+'/'+name
                cells = [raw['rows'][k+'/q'+str(q)] for q in range(6)]
                ordered = list(diag['rows'][k].values())
                self.assertEqual(sum(r['n'] for r in cells),6088)
                self.assertEqual(sum(r['n'] for r in ordered),6088)
                self.assertEqual(sum(r['eligible'] for r in ordered),400)
                self.assertEqual(sum(r['positive_margin'] for r in ordered),
                                 sum(r['correct'] for r in cells)-raw['rows'][k+'/all']['zero_return_margin'])
        k = 'clean/kind_linked_fixed'
        self.assertEqual(raw['rows'][k+'/same_q4']['both'],20)
        self.assertEqual(raw['rows']['clean/kind_hidden_fixed/same_q4']['both'],9)
        self.assertEqual(sum(raw['rows'][k+'/edge_q'+str(q)]['excluded'] for q in range(2,6)),60)
        self.assertEqual(diag['rows'][k]['q5']['retention']['groups_to_fail'],4)
        self.assertEqual(sum(r['correct'] for r in diag['rows'][k].values()),5928)


if __name__=='__main__':
    unittest.main()
