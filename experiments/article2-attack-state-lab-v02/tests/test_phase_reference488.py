import unittest

from phase_reference488 import BOTH, INSPECT, ROUTINE, Pending, direct, estimate, signature


class Reference(unittest.TestCase):
    def setUp(self):
        self.owner, self.version = object(), object()
        self.slot = Pending(self.owner, self.version, lambda: 47)
        self.eq = tuple(tuple(int(x == b) for x in range(4)) for b in range(4))
        self.map = tuple(tuple(x//2+b for x in range(4)) for b in range(4))

    def test_partition_changes_without_more_outputs(self):
        self.assertEqual(estimate(self.eq, 8), ROUTINE)
        self.assertFalse(direct(self.eq, True))
        self.assertEqual(estimate(self.map, 8), INSPECT)
        self.assertTrue(direct(self.map, True))
        self.assertEqual(signature((1,1,2,3)), signature((3,3,7,0)))

    def test_no_evidence(self):
        for rows, signal in [(None,8), (self.eq,0), (((0,0),(0,1)),8)]:
            self.assertEqual(estimate(rows,signal), BOTH)
            self.assertTrue(direct(rows,signal == 8))

    def test_exhaustive_binary_tables(self):
        from itertools import product
        for seq in product((0,1), repeat=9):
            rows = tuple(seq[i:i+3] for i in (0,3,6))
            self.assertEqual(estimate(rows,8) != ROUTINE, direct(rows,True))

    def test_bad_program(self):
        for problem in ([], ((),()), ((1,2),(1,True))):
            self.assertRaises(ValueError,estimate,problem,8)
            self.assertRaises(ValueError,direct,problem,True)

    def test_cancelled_and_late(self):
        self.slot.cancel()
        self.assertFalse(self.slot.publish(self.owner,self.version,(1,False)))
        self.assertRaises(ValueError,self.slot.take,self.owner,self.version,fallback=(9,True))

    def test_reassignment(self):
        self.assertTrue(self.slot.publish(self.owner,self.version,(1,False)))
        self.assertFalse(self.slot.publish(object(),self.version,(8,True)))
        self.assertRaises(ValueError,self.slot.publish,self.owner,self.version,(8,True))
        self.assertEqual(self.slot.take(self.owner,object(),fallback=(9,True)),((9,True),None,'changed'))

    def test_consume_once(self):
        self.assertRaises(ValueError,self.slot.take,object(),self.version,fallback=None)
        self.assertTrue(self.slot.publish(self.owner,self.version,(1,False)))
        self.assertEqual(self.slot.take(self.owner,self.version,fallback=None),((1,False),47,'applied'))
        self.assertRaises(ValueError,self.slot.take,self.owner,self.version,fallback=None)

    def test_no_late_correction(self):
        self.assertEqual(self.slot.take(self.owner,self.version,fallback=None),((0,False),None,'pending'))
        self.assertFalse(self.slot.publish(self.owner,self.version,(1,False)))
