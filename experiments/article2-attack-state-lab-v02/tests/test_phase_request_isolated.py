"""Invariance of the next task state under early answer faults."""
import unittest
from phase_request_isolated import Isolated
from phase_request_repair import Answer, Hint
from phase_request_series import Link
from test_phase_request_omission_ready import trained
from test_phase_request_recurrence import item


def stage():
    owner = Isolated(('s','t',1), *trained(True)[:3], (100,)*5)
    for i, (host, obj) in enumerate(((1,6),(2,6))):
        owner.begin(3*i, (item(i, host, obj),), complete=True)
        owner.issue(3*i+1, {})
        assert owner.close((Link(str(i),'a'),), 3*i+2)
    field = Hint('r','a','GET',2)
    c, = owner.begin(10, (field,), complete=True)
    return owner, c


class IsolatedTest(unittest.TestCase):
    def test_next_choices_ignore_earlier_reply_and_absence(self):
        traces = []
        for bit in (True,False,None):
            owner, first = stage()
            self.assertNotEqual(first.yes, first.no)
            reply = {} if bit is None else {'r':Answer(first.question,bit,15)}
            mask, = owner.issue(20, reply, trusted=True)
            self.assertEqual(mask,{True:first.yes,False:first.no,None:first.fallback}[bit])
            self.assertTrue(owner.close((Link('r','b'),), 25))
            series = []
            for i in range(10):
                rid = 'n'+str(i)
                series.append(owner.begin(30+i*3,(Hint(rid,'b','GET',2),),complete=True))
                series.append(owner.issue(31+i*3,{}))
                self.assertTrue(owner.close((Link(rid,'b'),),32+i*3))
            self.assertTrue(owner.valid)
            traces.append(series)
        self.assertEqual(traces[0],traces[1])
        self.assertEqual(traces[1],traces[2])

    def test_explicit_trust_only(self):
        for trusted, at in ((False,15),(1,15),(True,20),(True,10)):
            owner, first = stage()
            reply = Answer(first.question,True,at)
            self.assertEqual(owner.issue(20,{'r':reply},trusted=trusted),(first.fallback,))

    def test_no_late_numbers_or_unbound_response(self):
        owner, choice = stage()
        self.assertEqual(owner.issue(20,{'other':Answer(choice.question,True,15)},trusted=True),
                         (choice.fallback,))
        with self.assertRaises(TypeError):
            owner.close((Link('r','b'),),25,{'r':99})
        self.assertTrue(owner.close((Link('r','b'),),25))

    def test_broken_order(self):
        owner, _ = stage()
        self.assertFalse(owner.close((Link('r','b'),),25))
        self.assertFalse(owner.valid)
        owner.begin(30,(Hint('n','b','GET',2),),complete=True)
        self.assertEqual(owner.issue(35,{}),(63,))
