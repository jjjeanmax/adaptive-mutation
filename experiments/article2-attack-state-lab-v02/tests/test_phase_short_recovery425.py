import unittest

from phase_short_recovery425 import Recovery, ShortMemory


class TestRecovery(unittest.TestCase):
    def setUp(self):
        self.m = ShortMemory(3, {((('C', 200),)*i, 'C'): 1 << i for i in range(4)})
        self.c = Recovery(self.m)

    def series(self, numbers):
        out = []
        for n in numbers:
            out.append(self.c.issue(n, 'C'))
            self.c.finish(200)
        return out

    def test_exact_suffix(self):
        self.assertEqual(self.series([0,1,2,3,7,8,9,10,11]), [1,2,4,8,63,63,63,8,8])

    def test_missing_first_and_new_gap(self):
        self.assertEqual(self.series([1,2,4,5,6,7]), [63]*5+[8])

    def test_unknown_code_is_observed(self):
        c = Recovery(ShortMemory(1, {((('D',None),),'C'):4}))
        self.assertEqual(c.issue(5,'D'),63)
        c.finish(None)
        self.assertEqual(c.issue(6,'C'),4)

    def test_invalid_is_atomic(self):
        self.series([0])
        for number in (True,0,-1,1.0):
            with self.assertRaises(ValueError):
                self.c.issue(number,'C')
        with self.assertRaises(ValueError):
            self.c.issue(10,'!')
        self.assertEqual(self.c.issue(1,'C'),2)
        with self.assertRaises(ValueError):
            self.c.issue(4,'C')
        self.c.finish(200)
        self.assertEqual(self.series([2]),[4])

    def test_zero_depth(self):
        self.assertEqual(Recovery(ShortMemory(0,{((),'C'):1})).issue(8,'C'),1)
