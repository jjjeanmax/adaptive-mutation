import unittest

from phase_request_prefix_odds import Distribution, PrefixOdds, winner
from test_phase_request_anonymous import Model, call


def source(reverse=False):
    a,b = ('D','G') if reverse else ('G','D')
    return Distribution([[(a,200),('C',200)],[(b,200),('O',200)]]*30)


class TestOdds(unittest.TestCase):
    def test_strict_ratios_and_support(self):
        self.assertIsNone(winner(((19,20),(1,20)), 19))
        self.assertEqual(winner(((3,4),(1,40)), 19),0)
        self.assertEqual(winner(((1,40),(3,4)), 19),1)
        self.assertIsNone(winner(((1,2),(2,4)), 1))
        self.assertRaises(ValueError, Distribution, [[('C',200)]])
        a = source()
        self.assertEqual(a.estimate((('G',True),),'C'),(31,38))
        self.assertEqual(a.estimate((('G',False),),'C'),(31,128))

    def test_conflict_abstains_and_order_is_symmetric(self):
        for lane in [0,1]:
            for conflict in [False,True]:
                s = PrefixOdds(Model(), [source(),source(conflict)])
                self.assertIsNone(call(s).strict_lane)
                s.returned(lane,200)
                call(s,'D')
                s.returned(1-lane,200)
                a = call(s,'C')
                self.assertEqual(a.strict_lane, None if conflict else lane)
                self.assertEqual(a.loose_lane, a.strict_lane)
                s.returned(1-lane,200)
                self.assertEqual(s.suffix[1-lane][0], ('C',True))
                self.assertEqual(s.suffix[lane][0], ('G',True))

    def test_uncertain_history_resets_and_equal_history_ties(self):
        s = PrefixOdds(Model(), [source(),source()])
        call(s)
        call(s,'D')
        s.returned(0,200)
        s.returned(1,200)
        self.assertEqual(s.suffix,[(),()])
        self.assertIsNone(call(s,'C').loose_lane)

    def test_new_request_while_other_response_outstanding(self):
        s = PrefixOdds(Model(), [source(),source()])
        call(s)
        call(s,'D')
        s.returned(0,200)
        a = call(s,'C')
        self.assertIsNone(a.strict_lane)
        self.assertEqual(a.all_lanes,a.strict)
        self.assertEqual(s.suffix,[(),()])

    def test_single(self):
        s = PrefixOdds(Model(), [source(),source()], 1)
        a = call(s)
        self.assertEqual(a.all_lanes,a.strict)
        self.assertIsNone(a.strict_lane)
