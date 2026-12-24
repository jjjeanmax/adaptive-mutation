"""Paired selector, audit clock and invariance checks before opening the test labels."""
import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score98 as s
import measure98 as worker
from verify98 import verify_row


class Choice(unittest.TestCase):
    def test_select_independently(self):
        options = s.replies([1, 0, 3, 5, 3], [2, 1, 4, 2, 1])
        self.assertEqual(options, ((0,0), (0,3), (0,5), (1,1), (0,3), (1,2)))

    def test_missing_followup(self):
        self.assertEqual(s.replies([5,2,6,6,2],None)[3:], ((0,2),(1,6),(1,6)))

    def test_ambiguity_is_not_agreement(self):
        self.assertEqual(s.replies([1,6,6,6,6],[1,1,2,3,6])[3:], ((1,1),(1,2),(1,3)))

    def test_rounding(self):
        calls = [0,1,2,6]
        p = [[1/6]*6, [], []]
        row = [1]+worker.pack(calls,p)
        verify_row(row,calls,p)
        row[5] += 1
        with self.assertRaises(ValueError):
            verify_row(row,calls,p)

    def test_all_features_invariant_to_units(self):
        state = worker.setup()
        hs = [dict(occurred_s=t, received_s=t+.001, method='GET', bytes=n, source='http',
                   status=200, local_ref=[1,3]) for t,n in [(.05,1),(.12,32),(.18,1900)]]
        a = worker.infer(state,('one','a'),.2,hs,worker.SOURCES)
        b = worker.infer(state,('one','b'),.2,[dict(e,bytes=11*e['bytes']) for e in hs],worker.SOURCES)
        self.assertEqual(a,b)
        c = worker.infer(state,('one','c'),.2,[dict(e,bytes=1) for e in hs],worker.SOURCES)
        self.assertEqual(c[1][1],a[1][2])
        self.assertEqual(c[1][0],a[1][0])
        self.assertEqual(c[0][3],a[0][3])
