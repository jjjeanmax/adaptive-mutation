import unittest

from phase_interrupted444 import Interrupted
from phase_retirement442b import ConsistentRetirement
from phase_short_memory424 import ShortMemory


class InterruptedTest(unittest.TestCase):
    def setUp(self):
        rows = {((('C',None),),'G'):2, ((('D',None),('C',None)),'G'):1}
        self.model = Interrupted(ConsistentRetirement(ShortMemory(3,rows),()))
        self.s = self.model.cursor()

    def test_incomplete_prefix_and_recovery(self):
        self.s.finish(0, candidates=[('D',None,False)])
        self.s.finish(1, ('C',None,False))
        self.assertEqual(self.s.proposals('G'),(2,63,63,2,63,1))
        self.s.finish(2, ('G',None,False))
        self.s.finish(3, ('G',None,False))
        self.assertEqual(self.s.damage,0)
        self.assertEqual(len(set(self.s.proposals('C'))),1)

    def test_repeated_loss(self):
        for i in range(7):
            self.s.finish(i)
        self.assertEqual(len(self.s.full),3)
        self.assertEqual(self.s.count,7)
        self.assertEqual(self.s.proposals('G'),(63,)*6)

    def test_invalid_inputs(self):
        for bad in (False, 1, -1):
            with self.assertRaises(ValueError):
                self.s.finish(bad)
        with self.assertRaises(ValueError):
            self.s.finish(0,candidates=())
        with self.assertRaises(ValueError):
            self.s.finish(0,item=('Y',None,False))
        self.assertEqual(self.s.count,0)
