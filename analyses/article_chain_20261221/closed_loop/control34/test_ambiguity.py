from collections import Counter
from copy import deepcopy
from itertools import product
import unittest

from ambiguity import INDEX, archive, groups, limits, observation
from policy_check import AGE, compare, proposals, replay


class PolicyCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.table = proposals()

    def test_matched_histories(self):
        for node in INDEX:
            rows,example = replay(node)
            self.assertEqual(len(example),2)
            for (policy,h),actions in self.table.items():
                for variant in ('open','dependency','mandate'):
                    result = compare(rows,actions,variant)
                    self.assertEqual(sum(result),2400)
                    if policy in ('PI_obs','Prule') or (policy=='PI_phase' and h=='none'):
                        self.assertEqual(result,(2400,0,0,0))
            example_table = self.table['PI_phase','both']
            self.assertEqual(example_table['q0',],'a0')
            self.assertEqual(example_table['q5',],'aE')
            self.assertEqual(example_table['q0','q5'],'a0')
            self.assertEqual(compare(rows,example_table,'mandate'),
                             (1604,157,639,0) if node=='observed' else (1600,160,640,0))
            self.assertEqual(compare(rows,example_table,'dependency'),
                             (1603,317,480,0) if node=='observed' else (1600,320,480,0))

    def test_no_advantage_for_late_reference(self):
        from audit import PHASES
        row = dict(truth='q5',elapsed=AGE,answers={'mandate':list(PHASES)})
        table = self.table['PI_phase','both']
        self.assertEqual(compare([row],table,'mandate'),(1,0,0,0))
        row['elapsed'] -= 1
        self.assertEqual(compare([row],table,'mandate'),(0,0,1,0))


class Limits(unittest.TestCase):
    def test_nodes(self):
        for node,extra in zip(INDEX,[(2400,148,1830,931),(2400,150,1817,930)],strict=True):
            cells = groups(node)
            self.assertEqual(limits(cells),(2400,75,1800,880))
            self.assertEqual(limits(groups(node,True)),extra)
            self.assertEqual(sum(sum(c.values()) for c in cells.values() if len(c)==1),800)
            for j in ('q1','q2','q3','q4','q5'):
                self.assertEqual(sorted((v['q0'],v[j]) for (q,*_),v in cells.items()
                                        if q==j and len(v)==2),[(40,40),(40,80),(80,40)])
            self.assertEqual(limits(groups(node,modes=('delegate','wrong'))),(800,10,400,0))
            self.assertEqual(limits(groups(node,modes=('same',))),(400,5,200,0))

    def test_metadata_not_features(self):
        data,*_ = archive('observed')
        row = data[0][1][0]['rows'][0]
        other = deepcopy(row)
        other['mark'] = not row['mark']
        other['order']['signed'] += 1
        other['key'][0] = 'different'
        other['report']['samples'][0][3] += 1
        self.assertEqual(observation(other),observation(row))
        self.assertNotEqual(observation(other,True),observation(row,True))
        other['order']['delegated'] = not row['order']['delegated']
        self.assertNotEqual(observation(other),observation(row))

    def test_matches_exhaustive_search_at_budget_boundary(self):
        # Spending the full shared allowance once rules out spending it again.
        cells = {('q1',0):Counter(q0=1,q1=18),('q2',0):Counter(q0=1,q2=19),
                 ('q2',1):Counter(q0=18,q2=1),('q1',1):Counter(q1=2)}
        best = 0
        for choices in product(range(3),repeat=len(cells)):
            e = Counter()
            c = 0
            for ((q,_),group),decision in zip(cells.items(),choices,strict=True):
                if decision:
                    y,z = ('q0',q) if decision==1 else (q,'q0')
                    e[y] += group[y]
                    c += group[z]
            if all(cost<=1 for cost in e.values()):
                best = max(c,best)
        self.assertEqual(best,39)
        self.assertEqual(limits(cells)[-1],best)

    def test_incompatible_role(self):
        with self.assertRaises(ValueError):
            limits({('q1',):Counter(q3=1)})
