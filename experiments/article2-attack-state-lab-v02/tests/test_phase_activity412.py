from unittest import TestCase
from phase_activity412 import (Task, Receipt, Activity, assess, lag95, ALL,
                               IDLE, RUNNING, UNCERTAIN)


class TestActivity(TestCase):
    def setUp(self):
        self.t = Task('s','c','v','j','clock','p')
        self.start = Receipt(self.t,100,101)
        self.end = Receipt(self.t,115,117)

    def state(self, at, **extra):
        return assess(self.t, at, self.start, self.end, 5, phases=8,
                      complete_binding=True, **extra)

    def test_exact_boundaries(self):
        self.assertEqual(self.state(105), Activity(UNCERTAIN, ALL))
        self.assertEqual(self.state(106), Activity(RUNNING, 8))
        self.assertEqual(self.state(117), Activity(RUNNING, 8))
        self.assertEqual(self.state(118), Activity(IDLE, ALL))

    def test_margin_both_sides(self):
        self.assertEqual(self.state(109,margin=2).states, UNCERTAIN)
        self.assertEqual(self.state(110,margin=2).states, RUNNING)
        self.assertEqual(self.state(121,margin=2).states, RUNNING)
        self.assertEqual(self.state(122,margin=2).states, IDLE)

    def test_missing_and_late(self):
        for row in (None, self.start._replace(arrived=111)):
            self.start = row
            self.assertEqual(self.state(110),Activity(UNCERTAIN,ALL))
            self.assertEqual(self.state(125),Activity(IDLE,ALL))

    def test_cross_task(self):
        for field in self.t._fields:
            other = self.t._replace(**{field:'other'})
            self.end = Receipt(other,115,117)
            self.assertEqual(self.state(118), Activity(UNCERTAIN,ALL))
            self.assertEqual(self.state(109), Activity(RUNNING,8))

    def test_coverage_required(self):
        self.assertEqual(assess(self.t,112,self.start,None,5),Activity(UNCERTAIN,ALL))
        self.assertFalse(self.state(112).automatic_defender_action_authorized)

    def test_invalid(self):
        self.assertEqual(self.state(True),Activity(UNCERTAIN,ALL))
        for end in (Receipt(self.t,110,109),Receipt(self.t,70,80), False):
            self.end=end
            self.assertEqual(self.state(125),Activity(UNCERTAIN,ALL))

    def test_quantile(self):
        self.assertEqual(lag95([(1,n) for n in range(1,21)]),18)
        self.assertEqual(lag95([(2,1)]),0)
        for value in ([],[(True,1)],[(1,0.5)]):
            with self.assertRaises(ValueError):
                lag95(value)
