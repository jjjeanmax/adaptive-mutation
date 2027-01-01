import unittest

from phase_projection444 import Project,evaluate
from phase_interrupted444 import Interrupted
from phase_retirement442b import ConsistentRetirement
from phase_short_memory424 import ShortMemory


class PartialProjection(unittest.TestCase):
    def setUp(self):
        self.p = Project()
        self.a = (('D',200), ('G',200), ('C',401))
        self.b = (('D',200), None, ('C',401))
        self.p.add(self.a,'G',1)
        self.p.add(self.b,'G',0)

    def test_only_one_per_projection(self):
        self.assertEqual(len(self.p.complete),27)
        self.assertEqual(sum(sum(row) for row in self.p.all.values()),36)
        self.assertEqual(self.p.all[self.b,'G'],[1,1,0,0,0,0])
        self.assertEqual(self.p.complete[self.b,'G'],[0,1,0,0,0,0])

    def test_choices(self):
        self.assertEqual(evaluate([19,1,0,0,0,0]),(3,1,3))
        self.assertEqual(evaluate([20,1,0,0,0,0]),(3,1,1))
        self.assertEqual(evaluate([]),(63,63,63))

    def test_candidates_and_no_future(self):
        b = ConsistentRetirement(ShortMemory(3,{}),())
        s = Interrupted(b).cursor()
        s.finish(0,('D',200,False))
        s.finish(1,candidates=[('G',None,False)])
        s.finish(2,('C',401,False))
        self.assertEqual(self.p.answers(s,'G'),(63,63,3,1,3,2,2))
        self.assertEqual(self.p.answers(s,'X'),(63,)*7)
        self.assertEqual(s.count,3)
