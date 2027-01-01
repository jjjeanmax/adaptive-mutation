import unittest

from phase_prepared_step436 import Prepared
from phase_consumed_step436 import Answer, Frontier, UNKNOWN, Receipt
from phase_request_graph402 import OPS
from phase_short_memory424 import ShortMemory


class PreparedTest(unittest.TestCase):
    def setUp(self):
        self.items = [(17,12,()),(21,5,(('C',None),))]
        self.m = ShortMemory(3,{((), 'D'):2, ((('C',None),),'D'):8})

    def test_equivalent_on_first_call(self):
        for op in OPS:
            for step,v,h in self.items:
                original = Frontier(self.m)
                for args in self.items:
                    original.append(*args)
                self.assertEqual(Prepared(self.m,self.items)(1,op,step,v),
                                 original.choose(1,op,Receipt(1,op,step,v)))

    def test_only_one_choice_per_instance(self):
        p = Prepared(self.m,self.items,5)
        self.assertEqual(p(5,'D',21,5),Answer(21,8))
        self.assertEqual(p(5,'D',17,12),UNKNOWN)
        self.assertEqual(p(6,'D',21,5),UNKNOWN)

    def test_reject(self):
        for args in ((1,'D',17,5),(2,'D',17,12),(1,'no',17,12),(1,[],17,12),
                     (True,'D',17,12),(1,'D',17.0,12),(1,'D',17,12.0),
                     (1,'D',None,None),(1,'D',999,12)):
            p = Prepared(self.m,self.items)
            self.assertEqual(p(*args),UNKNOWN)
            self.assertEqual(p(1,'D',17,12),UNKNOWN)

    def test_added_late_or_reused(self):
        with self.assertRaises(ValueError):
            Prepared(self.m,self.items+self.items)
        p = Prepared(self.m,self.items)
        self.items.append((23,13,()))
        self.assertEqual(p(1,'D',23,13),UNKNOWN)

    def test_consistent_wrong_coordinates_are_not_detected(self):
        self.assertEqual(Prepared(self.m,self.items)(1,'D',17,12),Answer(17,2))
