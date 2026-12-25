"""Check the score contract independently of host speed."""
from collections import Counter, defaultdict
import unittest
import score147 as sc


class ScoreChecks(unittest.TestCase):
    def test_strict_at_each_boundary(self):
        def verdict(accept=5, done=7, cost=10, setup=0):
            return sc.eligibility([0,cost,3,1,2,4,accept,done,done+1],setup)
        self.assertEqual(verdict(),(True,True))
        self.assertEqual(verdict(setup=1),(True,True))
        self.assertEqual(verdict(setup=2),(False,False))
        self.assertEqual(verdict(cost=8),(True,False))
        self.assertEqual(verdict(cost=9,setup=1),(True,False))
        self.assertEqual(verdict(sc.s.LIMIT,sc.s.LIMIT+1,sc.s.LIMIT+5),(False,False))

    def test_no_cancellation_between_cases(self):
        c = Counter()
        sc.compare(c,10,8,1)
        sc.compare(c,8,10,1)
        self.assertEqual((c['new_exclusions'],c['rescued'],c['changed']),(1,1,2))
        self.assertEqual(c['gained']+c['lost'],0)

    def test_timing_of_both_pair_members(self):
        table = defaultdict(Counter)
        sc.pairs(table,'test',[(3,0,1),(3,0,2)],[1,8,2],[(True,False),(True,True),(True,True)])
        self.assertEqual(table['test/q3'],Counter(n=2,right=1,excluded=1,strict=0))
        self.assertEqual(table['test/q3'],table['test/all'])

    def test_inclusive_thresholds(self):
        c = Counter()
        for mask in [1]*17+[3,3,2]:
            sc.s.count(c,mask,0,(True,c['n']<16))
        sc.summarize(c,True)
        self.assertTrue(c['passed'])
        c['strict'] -= 1
        sc.summarize(c,True)
        self.assertFalse(c['passed'])
        self.assertTrue(c['logical'])

    def test_changed_reference_is_separate(self):
        row = (0,0,'',3,0)
        self.assertEqual(sc.views(row,'before'),(('primary',3),('ordered',0)))
        self.assertEqual(sc.views(row,'after'),(('primary',3),('ordered',3)))

    def test_controls_and_primary_results(self):
        d = sc.read('score147')
        self.assertEqual(d['trace'],sc.TIMES)
        for mode in sc.a.MODES:
            for case in ('off','foreign'):
                self.assertEqual(d['groups'][f'{mode}/{case}/primary/all']['changed'],0)
        for mode,r,e in [('single',318,0),('bursts',286,1)]:
            q = d['groups'][f'{mode}/normal/primary/q3']
            self.assertEqual((q['n'],q['right'],q['excluded']),(352,r,20))
            self.assertEqual(d['groups'][f'{mode}/normal/primary/all']['new_exclusions'],e)
            for n in (256,2048):
                prefix = f'{n}/{mode}/'
                for phase in range(6):
                    a,b = (d['timed'][prefix+k+f'/primary/q{phase}'] for k in ('normal','charged'))
                    self.assertLessEqual(b['strict'],a['strict'])
                    self.assertEqual(b['excluded'],a['excluded'])


if __name__=='__main__':
    unittest.main()
