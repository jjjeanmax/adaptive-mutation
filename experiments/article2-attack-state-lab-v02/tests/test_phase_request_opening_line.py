import unittest

from phase_request_opening_scope import (Change, CLEAR, GRANTED, FAILED, Q1,
                                         Q3, UNKNOWN, ALL)
from phase_request_opening_line import Candidate, PerLine, Retained
from phase_request_handler_history import CATALOG, OPEN


class LineTests(unittest.TestCase):
    def test_select_scope(self):
        for lane in (0,1):
            h = PerLine()
            for at,status in enumerate([401]*3+[200],1):
                h.begin(2*at,'POST',3,OPEN)
                h.closed(status)
                h.returned(2*at+1,lane,status)
            h.begin(10,'GET',3,CATALOG)
            pred = h.prepare(1,None)
            self.assertEqual(pred.choose(lane), 1|Q3)
            self.assertEqual(pred.choose(lane^1),1)
            for unknown in (None,False,True,'1',-1):
                self.assertEqual(pred.choose(unknown),1)
            self.assertEqual(h.prepare(1,Change(3,9,9)).choose(lane),1|Q1|Q3)
            self.assertTrue(h.closed(200))
            self.assertEqual(h.prepare(1,None).choose(),ALL)

    def test_bad_mask_never_hides_normal(self):
        for p in (Candidate(1,2,1),Candidate(1,True,1),Candidate(1,0,1)):
            self.assertEqual(p.choose(0),ALL)

    @staticmethod
    def past():
        h = Retained()
        for t,event in enumerate([FAILED]*3+[GRANTED],1):
            h.close(t,((0,'POST',3,event),))
        return h

    def test_same_alias_is_not_a_new_opening(self):
        h = self.past()
        h.close_checked(5,((0,'POST',3,CLEAR,UNKNOWN,None,False,None),))
        facts = h.additions(8,0,'GET',3,Change(3,6,7))
        self.assertEqual(facts.changed,Q1)
        self.assertFalse(facts.access)
        self.assertFalse(h.additions(8,1,'GET',3,Change(3,6,7)).changed)

    def test_unknown_does_not_invent_proof(self):
        h = Retained()
        for at in (1,2,3):
            h.close(at,((0,'POST',3,FAILED),))
        h.close_checked(4,((0,'POST',3,CLEAR,UNKNOWN,None,False,None),))
        h.close(5,((0,'POST',3,GRANTED),))
        self.assertFalse(h.additions(6,0,'GET',3).access)

    def test_conflict_or_other_site_resets(self):
        for details in ((3,True,None,None),(3,False,True,None),
                        (3,False,None,401),(2,False,None,None)):
            site,rotated,witness,status = details
            h = self.past()
            h.close_checked(5,((0,'POST',site,CLEAR,UNKNOWN,witness,rotated,status),))
            self.assertFalse(h.additions(8,0,'GET',3,Change(3,6,7)).changed)

    def test_simultaneous_hidden_does_not_carry_over(self):
        h = self.past()
        h.close_checked(5,((0,'POST',3,CLEAR,UNKNOWN,None,False,None),)*2)
        self.assertFalse(h.additions(8,0,'GET',3,Change(3,6,7)).changed)


if __name__ == '__main__':
    unittest.main()
