"""Synthetic tests only. Independent of archived observations."""
from collections import Counter
import unittest
import score267b as s


class Audit(unittest.TestCase):
    def test_equal_clocks_do_not_replace_primary(self):
        rows = [(1,1,'agent',4,3,True),(1,1,'agent',1,0,True),
                (5,5,'legit',0,0,True)]
        tags = ('before','after','apart')
        self.assertEqual(s.phases(rows,tags,'primary'),[4,1,0])
        self.assertEqual(s.phases(rows,tags,'ordered'),[3,1,0])
        with self.assertRaises(ValueError):
            s.phases(rows,['before','after','before'],'ordered')

    def test_full_denominator(self):
        c = Counter()
        for value in (8,25,63,1):
            s.measure(c,value,25 if value==8 else value,3)
        self.assertEqual([c[k] for k in ('n','ambiguous','excluded','correct','changed')],[4,2,1,1,1])
        self.assertEqual(c['gain_with_window'],0)
        self.assertEqual(c['new_exclusions'],0)

    def test_pair_requires_both_windows(self):
        refs = [(1,1,'legit',0,0,False),(2,3,'agent',3,3,False)]
        c,ok = s.summarize(refs,[0,3],['apart']*2,[1,8],[1,25],[(3,0,1,None)],{1})
        self.assertIsNone(ok)
        self.assertEqual(c['q03']['gained'],1)
        self.assertEqual(c['q03']['positive_sides'],1)
        self.assertEqual(c['q03']['correct_with_window'],0)
        self.assertEqual(c['q3']['gain_with_window'],1)
        self.assertEqual(c['first']['n'],1)

    def test_no_use_of_future_transition(self):
        refs = [(9,9,'agent',0,3,True)]
        tags = ['before']
        def evaluate(view):
            cells,_ = s.summarize(refs,s.phases(refs,tags,view),tags,[8],[25],[],set())
            return cells
        primary,alt = evaluate('primary'),evaluate('ordered')
        self.assertEqual(primary['q0']['new_exclusions'],1)
        self.assertEqual(alt['q3']['gained'],1)
        self.assertEqual(alt['q3']['gain_with_window'],0)
        self.assertEqual(primary['all']['n'],alt['all']['n'])

    def test_ordinary_counterexample(self):
        c = Counter()
        s.measure(c,8,25,0)
        self.assertEqual(c['new_exclusions'],1)
        self.assertEqual(c['excluded'],1)
        self.assertEqual(c['gained'],0)
        with self.assertRaises(ValueError):
            s.measure(c,8,9,3)

    def test_gate_thresholds_not_pooled(self):
        cells = [Counter(n=20,correct=16,excluded=1) for _ in range(6)]
        self.assertTrue(s.gate(cells))
        cells[0]['correct'] = 19
        cells[1]['correct'] = 15
        self.assertFalse(s.gate(cells))
        cells[1]['correct'] = 16
        cells[5]['excluded'] = 2
        self.assertFalse(s.gate(cells))
        cells[2] = Counter()
        self.assertIsNone(s.gate(cells))


if __name__=='__main__':
    unittest.main()
