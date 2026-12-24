"""Passive request grouping and transition bounds, with no external data."""
from itertools import product
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import online99
import changes99
import grid99

KEY = ('s','a')


class ConfirmTests(unittest.TestCase):
    def test_reference(self):
        for seq in product(range(7),repeat=3):
            for onset in range(7):
                log = [[0,0,0,v,onset] for v in seq]
                s = online99.Confirm()
                got = []
                for i,q in enumerate(seq):
                    a = s.update(KEY,4+i,q,onset,final=i==2)
                    if a.value is not None:
                        got.append((i,a.value))
                        self.assertEqual(a.request,4)
                self.assertEqual(got,[grid99.choose(log,0,'follow')])
                self.assertFalse(s.active)

    def test_separate_keys_and_termination(self):
        s = online99.Confirm()
        b = ('s','b')
        self.assertIsNone(s.update(KEY,4,3,3).value)
        self.assertIsNone(s.update(b,4,4,4).value)
        self.assertEqual(s.update(KEY,5,3,3,final=True).value,3)
        self.assertEqual(s.update(b,5,4,4,final=True).reason,'no_followup')
        self.assertFalse(s.active)
        self.assertEqual(s.update(KEY,4,0,0,final=True).value,0)

    def test_drop_source(self):
        s = online99.Confirm()
        s.update(KEY,4,3,3)
        a = s.update(KEY,5,3,3,available=False)
        self.assertEqual((a.request,a.value,a.reason),(4,6,'missing_source'))
        self.assertIsNone(s.update(KEY,6,3,3,final=True).value)

    def test_reject_bad_update(self):
        s = online99.Confirm()
        for tick,q,onset in [(5,0,0),(4,True,0),(4,0,7)]:
            with self.assertRaises(ValueError):
                s.update(KEY,tick,q,onset)
        self.assertFalse(s.active)


class Boundaries(unittest.TestCase):
    def test_exact_deadline(self):
        cut = changes99.START
        times = [cut*(i+1)+50_000_000 for i in range(120)]
        def score():
            return changes99.analyze([0,2*cut],[4,5],[4,4,5]+[6]*117,times)[0]
        prev,summary = score()
        self.assertEqual((prev,summary['q']),(4,5))
        self.assertTrue(summary['hit'] and summary['paired'])
        times[2] += 1
        self.assertFalse(score()[1]['hit'])

    def test_short_phase_counted_and_previous_missed(self):
        cut = changes99.START
        times = [cut*(i+1)+1 for i in range(120)]
        results = changes99.analyze([0,cut+10,cut+20],[0,2,3],[0]+[3]*119,times)
        self.assertEqual(len(results),2)
        self.assertTrue(results[0][1]['no_opportunity'])
        self.assertTrue(results[1][1]['hit'])
        self.assertFalse(results[1][1]['paired'])

    def test_boundary_and_bad_clock(self):
        cut = changes99.START
        times = [cut*(i+1)+1 for i in range(120)]
        results = changes99.analyze([0,cut+10,2*cut+1],[0,2,3],[0,2]+[3]*118,times)
        self.assertFalse(results[0][1]['hit'])
        times[2] = times[1]
        with self.assertRaises(ValueError):
            changes99.analyze([0],[0],[0]*120,times)
