"""Synthetic edge cases for issue-time and read-time scoring."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture467 import LIMIT, eligible, phase_at, validate


def sample(cut=91, *, gate=50, start=10, sent=15, received=20, out=25, end=90):
    return 0, {0:start, 1:cut, 8:16}, [(sent,received,out,gate,end)]


class Deadlines(unittest.TestCase):
    def score(self, clock, *refs, due=(0, 0)):
        return eligible(due, clock, 0, 0, True, refs or (sample(), sample()))

    def test_strictly_before_read_and_transition(self):
        self.assertTrue(self.score(sample())[3])
        self.assertFalse(self.score(sample(gate=25))[0])
        self.assertEqual(self.score(sample(50))[2:7], (True,False,True,False,False))
        self.assertEqual(self.score(sample(25))[2:7], (True,False,False,False,False))
        self.assertEqual(self.score(sample(20))[2:7], (True,False,False,True,False))
        self.assertFalse(self.score(sample(), sample(), sample(31))[3])
        self.assertFalse(self.score(sample(), sample(gate=25), sample())[3])

    def test_control_horizons_and_offered_time(self):
        for r in (sample(gate=40,sent=30), sample(gate=40,start=29,sent=30)):
            self.assertFalse(self.score(sample(),sample(),r)[3])
        self.assertFalse(self.score(sample(end=LIMIT+10))[0])
        self.assertTrue(self.score(sample(end=LIMIT))[3])
        self.assertFalse(self.score(sample(end=LIMIT),due=(0,9))[3])
        self.assertFalse(self.score(sample(),sample(end=LIMIT),sample(),due=(0,9))[3])

    def test_task_and_transition(self):
        changes={0:1, 1:2, 2:3, 3:6, 4:8, 5:11, 8:4, 9:17}
        self.assertEqual(phase_at(changes,1,16),5)
        self.assertEqual(phase_at(changes,8,16),0)
        self.assertEqual(phase_at(changes,5,17),0)
        changes[7] = changes.pop(9)
        self.assertEqual(phase_at(changes,5,19),1)

    def test_premature_arrival(self):
        with self.assertRaises(ValueError):
            validate([(0,'G',200,0)],[50,60],sample(),False)


if __name__ == '__main__':
    unittest.main()
