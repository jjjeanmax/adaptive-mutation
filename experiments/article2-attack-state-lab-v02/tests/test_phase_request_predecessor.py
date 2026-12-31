import unittest

from phase_request_predecessor import Observer, Choices, Cursor, alternatives
from phase_request_exclusions import Calibration
from test_phase_request_anonymous import Model


def observer():
    return Observer(Model(), Calibration().freeze())


class PredecessorTest(unittest.TestCase):
    def test_intervals_include_both_endpoints(self):
        for offset in range(7):
            c = Choices((1,2), (Cursor(1,10), Cursor(1,10+offset)))
            mask, lane = c.envelope(0,2)
            observed = [c.choose(Cursor(1,i), complete=True,error_ns=2)
                        for i in range(8,13)]
            self.assertEqual(mask, 3 if offset<=4 else 1)
            self.assertEqual(lane == 0, all(d.lane == 0 for d in observed))

    def test_erasures_and_scope(self):
        c = Choices((1,2),(Cursor(1,12),Cursor(2,13)))
        self.assertEqual(c.choose(None,complete=True), (3,None))
        self.assertEqual(c.choose(Cursor(2,None),complete=True), (2,1))
        self.assertEqual(c.choose(Cursor(1,12),complete=False), (63,None))
        self.assertEqual(c.choose(Cursor(4,12),complete=True), (63,None))
        with self.assertRaises(ValueError):
            c.choose(Cursor(0,12),complete=True)

    def test_unknown_on_tie_at_start(self):
        s = observer()
        p = s.issue_at(0,'GET','G')[-1]
        self.assertEqual(p.envelope(0,1), (1,None))
        self.assertEqual(s.last,[None,None])
        s.observe(200)
        s.return_at(1,1,200)
        self.assertEqual(s.last,[None,('G',200)])

    def test_overlapping_identical_status_missing_kind(self):
        s = observer()
        s.issue_at(0,'GET','G')
        s.observe(200)
        s.issue_at(1,'GET','D')
        s.observe(200)
        s.return_at(2,1,200)
        s.return_at(3,0,200)
        self.assertEqual(s.last, [None,None])
        p = s.issue_at(4,'GET','D')[-1]
        self.assertEqual(p.masks,(32,32))
        self.assertEqual(p.envelope(1,1), (32,None))

    def test_permutation_and_pending_do_not_modify_the_past(self):
        for lane in (0,1):
            s = observer()
            for i,op in enumerate(('G','D')):
                s.issue_at(i,'GET',op)
                s.observe(200)
            s.return_at(3,lane,200)
            p = s.issue_at(4,'GET','C')[-1]
            self.assertEqual(p.choose(None,complete=True),(2,lane))
            self.assertEqual(s.numbers,[0,0])
            self.assertEqual(s.last,[None,None])

    def test_control_benign_description_excludes_routine(self):
        self.assertEqual(alternatives(3,'D',('G',200)),(3,3,2))
        self.assertEqual(alternatives(3,'D',None),(3,3,3))
        self.assertEqual(alternatives(3,'G',('G',200)),(3,1,1))
        self.assertEqual(alternatives(2,'G',('G',200)),(2,2,2))

    def test_bad_order(self):
        s = observer()
        s.issue_at(1,'GET','G')
        s.observe(200)
        with self.assertRaises(ValueError):
            s.return_at(1,0,200)
