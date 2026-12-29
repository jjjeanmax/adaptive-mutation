"""python -I -B test_clock334.py"""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture334 as c


class Transplant(unittest.TestCase):
    def test_constant(self):
        clock = c.Clock([0,5,16,30],1,[3,3])
        for t in (0,1,16,7,30,31,16):
            self.assertEqual(clock(t),t+10)
        clock.audit()

    def test_piecewise(self):
        clock = c.Clock([0,100,200,300,400],1,[1,3])
        self.assertEqual([clock(t) for t in [10,100,101,110,110,200,210,310,400]],
                         [20,110,111,115,115,160,175,320,410])
        clock.audit()

    def test_tail(self):
        clock = c.Clock([0,100,200,300],0,[1,2,6])
        self.assertEqual(clock(350)-clock(300),50)
        self.assertEqual(clock(300),460)
        clock.audit()

    def test_collapse(self):
        clock = c.Clock([0,100,200,300],0,[1,10,20])
        clock(0)
        clock(1)
        with self.assertRaises(Exception):
            clock.audit()

    def test_overflow(self):
        with self.assertRaises(Exception):
            c.Clock([1,3,4],1,[1,1])


if __name__=='__main__':
    unittest.main()
