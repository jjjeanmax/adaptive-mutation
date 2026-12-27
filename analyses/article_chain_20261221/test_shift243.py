import unittest

import capture243 as c
from phase_request_resume_shift import shift_masks
from phase_request_two_lines import Track

FULL = (63,)*3
Q1 = (2,)*3


class ShiftTests(unittest.TestCase):
    def test_change_needs_a_full_window(self):
        for kind, after in ((2,1),(5,1),(5,2)):
            for service in (0,1,7):
                h = ((0,1,kind),)*4
                self.assertEqual(shift_masks(h,'GET',service,after), Q1)
                self.assertEqual(shift_masks(h[:3],'GET',service,after), FULL)
                self.assertEqual(shift_masks(h,'GET',service,kind), FULL)
                self.assertEqual(shift_masks(h,'POST',service,3), FULL)
                self.assertEqual(shift_masks(h,'GET',service,0), FULL)

    def test_one_missing_row_only(self):
        z = (0,1,2)
        for partial in ((0,0,2),(0,1,0),(0,0,0)):
            for j in range(4):
                h = (z,)*j + (partial,) + (z,)*(3-j)
                self.assertEqual(shift_masks(h,'GET',0,1),(63,2,63))
            self.assertEqual(shift_masks((z,partial)*2,'GET',0,1),FULL)

    def test_observed_conflict_never_means_missing(self):
        h = ((0,1,2),)*3
        for bad in ((0,2,2),(0,0,5),(0,0,9),(1,0,0),(0,1,9),(1,1,3)):
            self.assertEqual(shift_masks((*h,bad),'GET',1,1), FULL)

    def test_return_requires_same_service(self):
        h = ((0,1,1),(1,1,10),(0,1,9))
        self.assertEqual(shift_masks(h,'GET',0,1),(63,63,1))
        self.assertEqual(shift_masks(h,'GET',1,1), FULL)
        self.assertEqual(shift_masks(h,'POST',1,3),(63,63,1))
        self.assertEqual(shift_masks(h,'POST',0,3), FULL)
        self.assertEqual(shift_masks(((0,1,1),(1,0,10)),'GET',0,1), FULL)

    def test_bad_input(self):
        for h in ((),[], ((False,1,1),), ((0,1,-1),), (None,), ((0,1,2),)*49):
            self.assertEqual(shift_masks(h,'GET',0,1), FULL)

    def test_ambiguity_is_not_resolved_by_a_later_receipt(self):
        h = ((0,1,2),)*4
        old = Track(h,0,0)
        t = c.HandlerHistory()
        t.states = {(old,Track())}
        self.assertEqual(c.choices(t,c.GAP+1,'GET',0,1), bytes((1,63,63,63)))
        t = c.HandlerHistory()
        t.states = {(old,old)}
        self.assertEqual(c.choices(t,c.GAP+1,'GET',0,1), bytes((2,2,2,2)))
        t = c.HandlerHistory()
        t.states = {(old,old)}
        self.assertEqual(c.choices(t,c.GAP,'GET',0,1), bytes((0,63,63,63)))

    def test_ordinary_counterexample(self):
        # Four legitimate reads followed by a count collide with the pattern.
        self.assertEqual(shift_masks(((0,1,2),)*4,'GET',0,1), Q1)
