import unittest
from phase_partial_history425 import ShortMemory, PartialHistory


class Partial(unittest.TestCase):
    def setUp(self):
        keys = {((),'C'):1, ((('C',None),),'D'):1, ((('D',200),),'D'):2,
                ((('C',200),('C',200)),'D'):8, ((('D',200),('D',200)),'D'):4}
        self.point = ShortMemory(2,keys)
        keys[((('C',None),),'D')] = 17
        self.model = PartialHistory(self.point, ShortMemory(2,keys))
        self.c = self.model.cursor()

    def test_partial_union(self):
        self.assertEqual(self.c.issue(1,'D'),19)
        self.c.finish(200)
        self.assertEqual(self.c.issue(2,'D'),4)
        self.c.finish(200)
        self.assertEqual(self.c.issue(3,'D'),4)

    def test_retains_known_side(self):
        self.assertEqual(self.c.issue(0,'C'),1)
        self.c.finish(200)
        self.assertEqual(self.c.issue(2,'D'),8)
        self.c.finish(None)
        self.assertEqual(self.c.issue(3,'D'),63)

    def test_code_loss_vs_whole_loss(self):
        self.c.issue(0,'C')
        self.c.finish(None)
        self.assertEqual(self.c.issue(1,'D'),1)

    def test_large_jump(self):
        self.assertEqual(self.c.issue(10**18,'D'),12)
        with self.assertRaises(ValueError):
            self.c.issue(10**18+1,'C')
        self.c.finish(200)
        with self.assertRaises(ValueError):
            self.c.issue(1,'C')
        self.assertEqual(self.c.issue(10**18+1,'D'),4)

    def test_strict_checks(self):
        with self.assertRaises(ValueError):
            self.c.issue(True,'C')
        with self.assertRaises(ValueError):
            self.c.issue(3,'!')
        self.assertEqual(self.c.issue(0,'C'),1)
        with self.assertRaises(ValueError):
            self.c.finish(False)
        self.c.finish(None)
        with self.assertRaises(ValueError):
            self.c.finish(200)
        with self.assertRaises(ValueError):
            PartialHistory(self.point,ShortMemory(2,{}))
        with self.assertRaises(ValueError):
            PartialHistory(ShortMemory(2,{((),'C'):3}),ShortMemory(2,{((),'C'):1}))
