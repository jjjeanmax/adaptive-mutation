import unittest

from phase_task_allocation import Allocation,Task,assigned


class TaskAllocationTest(unittest.TestCase):
    def setUp(self):
        self.task = Task('s','g','v','t','c','r')
        self.obj = frozenset(('a','b'))
        self.a = Allocation(self.task,self.obj,2)

    def test_orders_both_clocks(self):
        def read(at,margin):
            return assigned(self.task,self.a,self.a._replace(received=4),at=at,margin=margin)
        self.assertFalse(read(4,0).available)
        self.assertFalse(read(6,1).available)
        self.assertEqual(read(7,1).available,self.obj)

    def test_unknown_clock_not_evidence(self):
        for t in (self.a,self.a._replace(received=None)):
            x = assigned(self.task,self.a._replace(received=None),t,at=6)
            self.assertEqual(x.conditional,self.obj)
            self.assertFalse(x.available)
        x = assigned(self.task,self.a._replace(received=10),self.a,at=5)
        self.assertFalse(x.conditional)

    def test_require_exact_agreement(self):
        for obj in [frozenset(),frozenset(('b',)),frozenset(('b','c')),None,{'a'}]:
            x = assigned(self.task,self.a,self.a._replace(areas=obj),at=9)
            self.assertFalse(x.conditional)
            self.assertFalse(x.available)

    def test_child_cannot_claim_neighbor(self):
        for attr in self.task._fields:
            foreign = self.task._replace(**{attr:'other'})
            x = assigned(self.task,self.a,self.a._replace(task=foreign),at=9)
            self.assertEqual(x.reason,'unbound')
            self.assertFalse(x.available)

    def test_bad_types_do_not_confirm(self):
        for a in [None, self.a._replace(received=True), self.a._replace(task=tuple(self.task))]:
            self.assertFalse(assigned(self.task,self.a,a,at=3).available)
        self.assertFalse(assigned(self.task,self.a,self.a,at=3,margin=-1).available)
