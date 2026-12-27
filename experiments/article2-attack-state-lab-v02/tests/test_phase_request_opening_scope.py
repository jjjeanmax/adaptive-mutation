import unittest

from phase_request_opening_scope import (
    AGE_Q2, CLEAR, FAILED, GRANTED, OTHER, Q1, Q2, Q3, GAP, DEPTH, ALL,
    Additions, BoundHistory, Change, History, Trail, advance, extensions,
    outcome, widen,
)
from phase_request_handler_history import CATALOG, FORWARD, OPEN, UNKNOWN


def opened(service=7):
    line = Trail()
    for at, event in enumerate([FAILED, FAILED, FAILED, GRANTED], 1):
        line = advance(line, at, 'POST', service, event)
    return line


class OpeningTests(unittest.TestCase):
    def test_require_link_and_rotation(self):
        for kind in (OPEN, UNKNOWN):
            self.assertEqual(outcome('POST',kind,None,witness=True,rotated=True), GRANTED)
            self.assertEqual(outcome('POST',kind,None,witness=False,rotated=False), FAILED)
            for bit, rotated in [(None,True),(1,True),(False,True),(True,False)]:
                self.assertEqual(outcome('POST',kind,None,witness=bit,rotated=rotated), CLEAR)
        self.assertEqual(outcome('POST',OPEN,401,witness=True,rotated=True), CLEAR)
        self.assertEqual(outcome('POST',FORWARD,200,witness=True,rotated=True), CLEAR)
        self.assertEqual(outcome('POST',FORWARD,200,rotated=False), OTHER)
        self.assertEqual(outcome('POST',UNKNOWN,None), CLEAR)
        self.assertEqual(outcome('POST',OPEN,409), CLEAR)
        self.assertEqual(outcome('POST',OPEN,200), GRANTED)
        self.assertEqual(outcome('POST',OPEN,401), FAILED)
        self.assertEqual(outcome('GET',CATALOG,200), OTHER)

    def test_one_opening_alone_cannot_widen(self):
        for n in range(3):
            past = Trail()
            for at in range(n):
                past = advance(past,at,'POST',1,FAILED)
            past = advance(past,4,'POST',1,GRANTED)
            self.assertEqual(extensions(past,7,'GET',1,Change(1,5,6)), Additions())

    def test_opening_only_same_service_and_next(self):
        p = opened()
        self.assertEqual(extensions(p,5,'GET',7), Additions(Q3))
        self.assertEqual(extensions(p,5,'GET',8), Additions())
        self.assertEqual(extensions(p,4,'GET',7), Additions())
        p = advance(p,5,'GET',7,OTHER)
        self.assertEqual(extensions(p,6,'GET',7), Additions())

    def test_interruption_scope_order_and_expiry(self):
        p = opened()
        for change in (None, Change(8,5,6), Change(7,4,5), Change(7,6,5),
                       Change(7,5,7), Change(True,5,6)):
            self.assertEqual(extensions(p,7,'GET',8,change), Additions())
        change = Change(7,5,6)
        self.assertEqual(extensions(p,7,'GET',8,change), Additions(0,Q1))
        self.assertEqual(extensions(p,7,'GET',7,change), Additions(Q3,Q1))
        self.assertEqual(extensions(p,7,'POST',7,change), Additions())
        self.assertEqual(extensions(p,GAP+5,'GET',7,change), Additions())
        for at in range(5,DEPTH+1):
            p = advance(p,at,'POST',7,OTHER)
        self.assertEqual(extensions(p,DEPTH+1,'GET',8,change).changed,Q1)
        p = advance(p,DEPTH+1,'GET',8,OTHER)
        self.assertEqual(extensions(p,DEPTH+2,'GET',8,change), Additions())

    def test_reset_on_conflict_or_opening_elsewhere(self):
        for event in (CLEAR, GRANTED, FAILED):
            p = advance(opened(),5,'POST',8,event)
            self.assertEqual(extensions(p,8,'GET',8,Change(7,6,7)), Additions())

    def test_boundary_does_not_read_current_result(self):
        p = Trail()
        for tick in range(0,AGE_Q2,100_000_000):
            p = advance(p,tick,'POST',3,FAILED)
        self.assertEqual(extensions(p,AGE_Q2-1,'POST',3), Additions())
        risk = extensions(p,AGE_Q2,'POST',3)
        self.assertEqual(risk,Additions(0,0,Q3))
        self.assertEqual(widen(Q2,risk),Q2)
        self.assertEqual(widen(Q2,risk,boundary=True),Q2|Q3)
        self.assertEqual(widen(1,risk,boundary=True),1)

    def test_preserve_original_for_all_masks_including_normal(self):
        for base in range(1,64):
            for value in (Additions(), Additions(Q3,Q1), Additions(0,0,Q3)):
                self.assertEqual(widen(base,value,boundary=True)&base,base)
        self.assertEqual(widen(1,Additions(Q3,Q1)),1|Q3|Q1)
        self.assertEqual(widen(0,Additions()),ALL)
        self.assertEqual(widen(1,Additions(True)),ALL)

    def test_order_and_cross_line(self):
        h = BoundHistory()
        for at,event in enumerate([FAILED]*3+[GRANTED],1):
            h.close(at,((1,'POST',1,event),))
        for lane in (-1,0,False,None):
            self.assertEqual(h.additions(5,lane,'GET',1), Additions())
        self.assertEqual(h.additions(5,1,'GET',1),Additions(Q3))
        h.close(5,((1,'POST',1,OTHER),(1,'POST',1,OTHER)))
        self.assertEqual(h.additions(9,1,'GET',1,Change(1,6,7)),Additions())
        with self.assertRaises(ValueError):
            h.close(5,((1,'GET',1,OTHER),))

    def test_anonymous_may_and_must(self):
        h = History()
        for at,status in enumerate([401]*3+[200],1):
            self.assertTrue(h.begin(2*at,'POST',3,OPEN))
            self.assertTrue(h.closed(status))
            self.assertTrue(h.returned(2*at+1,0,status))
        self.assertTrue(h.begin(10,'GET',3,CATALOG))
        self.assertEqual(h.additions(),(Additions(Q3),Additions()))
        self.assertTrue(h.closed(200))
        self.assertTrue(h.begin(11,'GET',1,CATALOG))
        self.assertEqual(h.additions(Change(3,9,10)),(Additions(0,Q1),Additions()))

    def test_return_does_not_repair_missing_status(self):
        h = History()
        for at,status in enumerate([401]*3+[200],1):
            h.begin(2*at,'POST',3,OPEN)
            h.closed(status if at != 3 else None)
            h.returned(2*at+1,1,status)
        h.begin(10,'GET',3,CATALOG)
        self.assertEqual(h.additions(),(Additions(),Additions()))


if __name__ == '__main__':
    unittest.main()
