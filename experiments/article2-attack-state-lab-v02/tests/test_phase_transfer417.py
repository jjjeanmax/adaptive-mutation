import unittest
from itertools import product

from phase_transfer417 import (ALL, UNKNOWN, Batch, Part, Receipt, Scope, Transfer)


def example():
    s = Scope(2, 1, 44, 13, 8, 11, 6)
    return Batch(s, (Part(1, 3, 3), Part(2, 2, 3)), 1, (), Part(13, 2, 3), 1)


def receipt(b, n=2):
    return Receipt(b.scope, n, b.scope.peer, True, True)


class Returns(unittest.TestCase):
    def test_return_is_not_independent_of_original(self):
        b = example()
        r = receipt(b)
        for first,expected in [(3,1), (2,2), (None,3)]:
            v = Transfer(b,first).receive(r,16)
            self.assertEqual((v.accounts,v.possible,v.conditional),
                             (expected,17,{1:1,2:16,3:17}[expected]))
            self.assertFalse(v.automatic_defender_action_authorized)

    def test_direct_and_disagreement(self):
        b = example()
        r = receipt(b,None)._replace(direct=2)
        self.assertEqual(Transfer(b,None).receive(r,4).accounts,2)
        self.assertEqual(Transfer(b,3).receive(r._replace(remaining=2),4),UNKNOWN)
        self.assertEqual(Transfer(b,3).receive(receipt(b,1),4),UNKNOWN)

    def test_no_default_zero_phase(self):
        b = example()
        for worker in (0,b.scope.incumbent,b.scope.peer):
            r = Receipt(b.scope,0,worker,False,True)
            v = Transfer(b,3).receive(r,8)
            self.assertEqual((v.taken,v.continuation,v.possible),(False,worker,0))
            self.assertEqual(Transfer(b,3).receive(r._replace(remaining=2),8),UNKNOWN)

    def test_missing_and_reused(self):
        b = example()
        s = Transfer(b,None)
        self.assertEqual(s.receive(None,2),UNKNOWN)
        self.assertEqual(s.receive(receipt(b),2),UNKNOWN)
        r = receipt(b)
        for option in [dict(complete=False),dict(scope=b.scope._replace(revision=2)),
                       dict(remaining=True),dict(taken=1),dict(continuation=13),
                       dict(direct=True),dict(continuation=False)]:
            self.assertEqual(Transfer(b,2).receive(r._replace(**option),32),UNKNOWN)

    def test_bad_evidence(self):
        b = example()
        for opt in [dict(returned=999),dict(requested=True),dict(added=(b.target,)),
                    dict(target=Part(13,1,4)),dict(initial=()),dict(target=Part(13,99999,2)),
                    dict(scope=b.scope._replace(old=13))]:
            with self.assertRaises(ValueError):
                Transfer(b._replace(**opt),2)
        for start in [-1,False,6,1]:
            with self.assertRaises(ValueError):
                Transfer(b,start)

    def test_exhaustive_small_groups(self):
        b = example()
        for left,right,add in product((1,2,3),repeat=3):
            batch = b._replace(initial=(Part(1,3,left),Part(2,2,right)),
                               added=(Part(3,1,add),))
            feasible = [(3*(i==1)+2*(j==1),2*(j==1)+(k==1)+2*(z==1),z)
                        for i,j,k,z in product((1,2),repeat=4)
                        if left&i and right&j and add&k]
            for first in {None}|{t[0] for t in feasible}:
                for n in (None,0,1,2,3,4,5):
                    truth = {z for a,m,z in feasible
                             if first in (None,a) and n in (None,m)}
                    v = Transfer(batch,first).receive(receipt(batch,n),2)
                    if truth:
                        self.assertEqual(v.accounts,sum(truth))
                    else:
                        self.assertEqual(v,UNKNOWN)
