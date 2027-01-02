import sqlite3
import unittest

from phase_reservation475b import occupied, target, signature, fit_direct, decide, UNKNOWN


class ReservationTest(unittest.TestCase):
    def test_lock_and_release(self):
        uri = 'file:reservation475b_test?mode=memory&cache=shared'
        writer, probe = [sqlite3.connect(uri, uri=True, timeout=0) for _ in range(2)]
        self.addCleanup(writer.close)
        self.addCleanup(probe.close)
        self.assertFalse(occupied(probe))
        self.assertFalse(probe.in_transaction)
        writer.execute('BEGIN IMMEDIATE')
        self.assertTrue(occupied(probe))
        self.assertFalse(probe.in_transaction)
        with self.assertRaises(ValueError):
            occupied(writer)
        self.assertTrue(writer.in_transaction)
        writer.rollback()
        self.assertFalse(occupied(probe))
        probe.execute('PRAGMA busy_timeout=1')
        with self.assertRaises(ValueError):
            occupied(probe)

    def test_erasures(self):
        for signals in ((False,False),(True,True),(True,None),(None,False),(None,None)):
            self.assertEqual(target(signals), UNKNOWN)
        self.assertEqual(target((False,True)), 2)
        self.assertEqual(target((True,False)), 1)
        for invalid in [(0,1), (False,), (None, 'late')]:
            with self.assertRaises(ValueError):
                target(invalid)

    def test_direct_and_permutation(self):
        left, right = [tuple((s,200) for s in seq) for seq in ('GOLHJ','GOCHJ')]
        self.assertIsNone(signature(left[-2:]))
        table = fit_direct([[(s,k,q) for s,k in line]+[('R',200,q)]
                            for line,q in ((left,0),(right,5))])
        left, right = signature(left), signature(right)
        self.assertEqual(decide('direct',(True,False),(left,right),table), (1,1))
        self.assertEqual(decide('direct',(False,True),(right,left),table), (2,1))
        self.assertEqual(decide('direct',(True,True),(left,right),table), (7,33))
        self.assertEqual(decide('direct',(None,None),(right,right),table), (7,32))
        self.assertEqual(decide('direct',(True,False),(None,left),table), (1,63))

    def test_no_observation_uses_both(self):
        class Reader:
            def __init__(self, value):
                self.value = value
            def begin(self, op):
                if op != 'R':
                    raise ValueError(op)
                return self.value
        rows = (Reader(32),Reader(1))
        self.assertEqual(decide('absent',(True,False),rows,{}), (7,33))
        self.assertEqual(decide('phase',(True,False),rows,{}), (1,32))
        self.assertEqual(decide('phase',(False,None),rows,{}), (7,33))
