from itertools import product
import unittest

from phase_first_row import Assignment, Invocation, ALL, DUE_NS
from phase_local_row import LocalRow, UNKNOWN

KEY = Invocation('s', 'a', 1, 'key')
PLAN = Assignment(KEY, 'v1', 0, 3)
EXEC = PLAN._replace(available=5)


def make(plan=PLAN, owner=EXEC, *, valid=True, training=True):
    return LocalRow(plan, owner, complete=valid, exercise=training)


class LocalTests(unittest.TestCase):
    def test_consumed(self):
        for h, receiver, eager in product(range(1,6), range(3), (0,1)):
            kind = (1,2,2,3,4)[h-1]
            bits = (1,2,1,0,2)[h-1]
            r = make().first(KEY,6,7,receiver,kind,3 if eager else bits,bits)
            q = h if receiver else 0
            self.assertEqual(r.used, (q,))
            self.assertEqual(r.loaded, (2,3) if q in (2,3) and eager else (q,))

    def test_different_execution(self):
        for owner in (None, EXEC._replace(key=KEY._replace(serial=2)),
                      EXEC._replace(version='other'),EXEC._replace(recipient=1),
                      EXEC._replace(available=6)):
            self.assertEqual(make(owner=owner).first(KEY,6,7,1,2,3,1),UNKNOWN)

    def test_missing_and_spent(self):
        for obj in (make(valid=0), make(training=False), make(plan=None)):
            self.assertEqual(obj.first(KEY,6,7,1,2,3,1), UNKNOWN)
        for key in (None, KEY._replace(task='b'), KEY._replace(serial=True)):
            obj = make()
            self.assertEqual(obj.first(key,6,7,1,2,3,1),UNKNOWN)
            self.assertEqual(obj.first(KEY,6,7,1,2,3,1),UNKNOWN)

    def test_ambiguous_drop_and_clock(self):
        for mask,used in ((1,2),(2,1),(3,None),(False,0),(3,True),(3,9),(3,0)):
            self.assertEqual(make().first(KEY,6,7,1,2,mask,used),UNKNOWN)
        for now in (5,6+DUE_NS,False):
            self.assertEqual(make().first(KEY,6,now,1,2,3,1),UNKNOWN)
        ok = make().first(KEY,6,7,1,2,3,3)
        self.assertEqual(ok.used, (2,3))
        self.assertEqual(make().delivered(ok,6,6+DUE_NS).used, ALL)
