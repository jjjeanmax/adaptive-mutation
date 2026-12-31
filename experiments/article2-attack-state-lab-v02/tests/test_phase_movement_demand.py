from itertools import product
import unittest

from phase_movement_demand import (Movement, Decision, prepare, accept,
                                   UNKNOWN, MANUAL_ONLY, INDEPENDENT)


class DemandTest(unittest.TestCase):
    def test_partial_exact(self):
        for limit,after in product(range(1,7),range(7)):
            for before,pending in product([None,*range(after,8)],[None,True,False]):
                row = Movement((1,2,3),limit,after,before,pending)
                expected=0
                for bal,other in product(range(after,8),[True,False]):
                    if before is not None and bal!=before or pending is not None and pending!=other:
                        continue
                    expected |= 2 if bal>=limit>after and not other else 1
                self.assertEqual(accept(prepare(row),row.key),expected)

    def test_boundary_and_duplicate(self):
        key=(2,3,4)
        m=Movement(key,10,9,10,False)
        self.assertEqual(prepare(m).possible,INDEPENDENT)
        self.assertEqual(prepare(m._replace(pending=True)).possible,MANUAL_ONLY)
        self.assertEqual(prepare(m._replace(after=10)).possible,MANUAL_ONLY)
        self.assertEqual(prepare(m._replace(before=9)).possible,MANUAL_ONLY)

    def test_identity_validation(self):
        m=Movement((1,2,3),10,6,12,False)
        d=prepare(m)
        for key in [(1,3,3),(1,2,4),(2,2,3),(True,2,3),None,[1,2,3]]:
            self.assertEqual(accept(d,key),UNKNOWN)
        self.assertEqual(accept(Decision((True,2,3),1),m.key),UNKNOWN)
        self.assertEqual(accept(Decision(m.key,True),m.key),UNKNOWN)

    def test_bad_values(self):
        m=Movement((1,2,3),10,6,12,False)
        for candidate in (None,m._replace(before=4),m._replace(threshold=0),
                          m._replace(pending=1),m._replace(after=False),m._replace(before=True)):
            self.assertEqual(prepare(candidate).possible,UNKNOWN)
