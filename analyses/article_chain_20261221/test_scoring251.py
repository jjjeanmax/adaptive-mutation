"""Small independent checks. No external logs required."""
import json
from itertools import product
import unittest

from capture251 import ref, predict
from phase_case_resolution import Vote, EMPTY
from score251 import limits, paired, changes, side_ceiling, profile, OUT
from review251 import review

TP = Vote(20, 20, 2, 2)
BP = Vote(0, 20, 1, 1)


def card(at):
    return at, at+20, ('signal',), ()


class TestForecasts(unittest.TestCase):
    def test_strict_cutoff_and_idempotent_ties(self):
        day = ref.DAY
        history = [(0,(7,i),('signal',),(),True) for i in range(20)]
        data = {(7,50):card(day), (7,51):card(day+1), (7,52):card(day+1)}
        rows = dict(predict(history, data, 1))
        self.assertEqual(rows[7,50], (EMPTY,)*3)
        self.assertEqual(rows[7,51], rows[7,52])
        self.assertTrue(all(v.stable == 2 for v in rows[7,52]))
        self.assertEqual(dict(predict(history, data, 7))[7,52], (EMPTY,)*3)

    def test_outside_and_future_labels(self):
        history = [(i,(7,i),('signal',),(),i < 20) for i in range(40)]
        data = {(7,80):card(ref.DAY+20), (7,81):card(ref.DAY+40),
                (8,80):card(ref.DAY+20)}
        rows = dict(predict(history, data, 1))
        self.assertEqual([v.stable for v in rows[7,80]], [2,2,2])
        self.assertEqual([v.stable for v in rows[7,81]], [3,2,1])
        for v in rows[8,80]:
            self.assertEqual((v.hits, v.stable), (v.total, 3))

    def test_no_hidden_information_in_output(self):
        self.assertEqual(profile([TP],[0]), profile([Vote(40,40,2,2)],[0]))
        self.assertNotEqual(profile([TP],[0]), profile([Vote(40,40,2,3)],[0]))

    def test_budget_by_exhaustive_enumeration(self):
        for cells in product([(0,3),(1,0),(2,1),(3,2),(4,1)], repeat=3):
            for budget in range(4):
                expected = max(sum(t*pick for pick,(t,b) in zip(choice, cells))
                               for choice in product([0,1],repeat=3)
                               if sum(b*pick for pick,(t,b) in zip(choice,cells)) <= budget)
                self.assertEqual(side_ceiling(cells,budget), expected)

    def test_crossed_profiles_even_with_different_pairs(self):
        rows = {0:[TP],1:[BP],2:[BP],3:[TP]}
        result = limits([(0,1),(2,3)], rows, (0,))
        self.assertEqual(result['different'], 2)
        self.assertEqual(result['ceiling_tp'], 0)
        self.assertEqual(result['ceiling_bp'], 0)

    def test_flip_uncertainty_and_correct(self):
        rows = {0:(TP,BP,TP),1:(TP,TP,BP),2:(BP,BP,TP),3:(TP,TP,EMPTY)}
        delta = changes({0:'TP',1:'BP',2:'BP',3:'TP'}, rows)
        self.assertEqual(delta['BP']['added_errors'], 1)
        self.assertEqual(delta['BP']['removed_errors'], 1)
        self.assertEqual(delta['TP']['lost'], 1)
        group = paired([(0,1),(3,2)],rows)
        self.assertEqual(group['recent']['stable'], {'correct':1,'uncertain':1})
        self.assertEqual(group['recent']['order']['different_stable'], 2)

    def test_pair_regression_even_with_passing_totals(self):
        group = {'joint':{'n':1}, 'local':{'tables':{'TP':{'TP':1},'BP':{'BP':1}}},
                 'recent':{'tables':{'TP':{'BP':1},'BP':{'BP':1}}}}
        row = dict(checks={'TP_retained':True},paired={'all':group})
        result = review({'lag':{'1':row,'7':row}})
        self.assertFalse(result['retain'])
        self.assertFalse(result['checks']['7']['all_TP_exclusions'])


class TestArchive(unittest.TestCase):
    def test_accounting(self):
        data = json.loads(OUT.read_bytes())
        self.assertIsNone(data['phase_accuracy'])
        self.assertIsNone(data['receipt_time'])
        self.assertEqual(sum(data['cases'].values()),723548)
        for row in data['lag'].values():
            for kind, other in [('TP','BP'),('BP','TP')]:
                c = row['changes'][kind]
                a, b = [row['methods'][k]['tables']['stable'][kind]
                        for k in ('local','recent')]
                self.assertEqual(b[kind]-a[kind], c['gained']-c['lost'])
                self.assertEqual(b[other]-a[other], c['added_errors']-c['removed_errors'])
            for k, n in [('all',1054),('without_leader',767)]:
                group = row['paired'][k]
                self.assertEqual(group['joint']['n'],n)
                for m in ['local','first','recent']:
                    single = group[m]
                    self.assertEqual(sum(single['stable'].values()), n)
                    self.assertLessEqual(single['limits']['different'], group['joint']['different'])
                    for side in ['tp','bp']:
                        self.assertLessEqual(single['limits']['ceiling_'+side],
                                             group['joint']['ceiling_'+side])
        self.assertFalse(review(data)['retain'] and not data['passed'])


if __name__ == '__main__':
    unittest.main()
