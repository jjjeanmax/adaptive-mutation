from itertools import product
import unittest
from phase_finite_release import Program, Prepared, UNKNOWN, classify


class FiniteRelease(unittest.TestCase):
    def setUp(self):
        self.p=Program((1,2,3),1,(0,0,0,0,1,1),(3,3,2,2,0,0),(0,0,1,1,1,1),(4,4,4,4,9,9))

    def test_combine(self):
        self.assertEqual(classify(self.p).retained,'map')
        self.assertEqual(classify(self.p,True).retained,'summary')
        self.assertEqual(classify(self.p).possible,('q0','q3'))
        value=self.p._replace(current=(11,12,11,12,71,72))
        self.assertEqual(classify(value).possible,('q0','q5'))

    def test_reference(self):
        labels=(self.p.category,self.p.group,tuple(range(6)))
        for v in product(range(2),repeat=6):
            for w in product(range(2),repeat=6):
                target=None
                for name,expected in zip(('summary','map','record'),labels):
                    if all((expected[i]==expected[j])==((v[i],w[i])==(v[j],w[j]))
                           for i in range(6) for j in range(i)):
                        target=name
                decision=classify(self.p._replace(prior=v,current=w))
                self.assertEqual(decision.retained,target)
                self.assertFalse(decision.automatic_defender_action_authorized)

    def test_no_hidden_cache_fallback(self):
        item=Prepared(self.p)
        self.assertIs(item.use(self.p._replace(),1),UNKNOWN)
        self.assertIs(item.use(self.p,2),UNKNOWN)
        self.assertIs(item.use(self.p,True),UNKNOWN)
        self.assertEqual(item.use(self.p,1),classify(self.p))

    def test_malformed(self):
        for args in (dict(group=(0,1)),dict(category=(0,1,0,0,1,1)),
                     dict(revision=True),dict(scope=(1,2)),dict(prior=None),
                     dict(prior=[1]*6),dict(current=None),dict(current=(True,)*6)):
            self.assertIs(classify(self.p._replace(**args)),UNKNOWN)

    def test_same_size_not_same_partition(self):
        p=self.p._replace(current=(0,0,0,0,0,0),prior=(1,0,2,2,1,1))
        self.assertEqual(len(set(p.prior)),len(set(p.group)))
        self.assertIs(classify(p),UNKNOWN)
