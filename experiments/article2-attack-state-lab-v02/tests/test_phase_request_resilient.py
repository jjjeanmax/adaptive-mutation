"""Incomplete inputs, one wrong field, optional repeat and invisible history."""
import unittest

from phase_request_resilient import (Observer, Hint, Decision, ALL, recent,
                                     at_most_one, conditioned)
from phase_request_series import Link
from phase_request_visible import Window
from test_phase_request_projected import create, entry, item


class Resilient(unittest.TestCase):
    def setUp(self):
        self.row = {7:(entry(2),entry(4)), None:(entry(2),entry(1)), -1:(entry(8),entry(1))}
        self.table = {3:self.row, None:{None:(entry(2),entry(32))}}

    def test_one_field_error_includes_unseen_values(self):
        self.assertEqual(at_most_one(self.table,0,'GET',3),ALL)
        tab = {3:{None:(entry(1),entry(1))},None:{None:(entry(1),entry(8))}}
        self.assertEqual(at_most_one(tab,0,'GET',3),1)
        self.assertEqual(at_most_one(tab,0,'POST',3),ALL)
        self.assertEqual(at_most_one(tab,0,'GET',4),ALL)

    def test_repeat_false_keeps_both_residual_classes(self):
        f = lambda seen, b: conditioned(self.table,0,'GET',3,frozenset(seen),b)
        self.assertEqual(f([7],True),2)
        self.assertEqual(f([7],False),10)
        self.assertEqual(f([],True),ALL)
        self.assertEqual(f([],False),10)
        self.assertEqual(f([7],None),10)
        for bad in ([8],[-1],[None]):
            self.assertEqual(f(bad,True),ALL)
        self.assertEqual(conditioned(self.table,0,'POST',99,frozenset(),False),32)
        self.assertEqual(conditioned(self.table,0,'POST',99,frozenset(),True),ALL)

    def test_window_union_by_service_and_depth(self):
        w = Window().append(item(0,1,7)).append(item(1,1,8)).append(item(2,2,9))
        x = Window().append(item(3,1,3))
        self.assertEqual(recent((x,w),1),{3,8})
        self.assertEqual(recent((w,x),2),{9})
        self.assertEqual(recent((),1),set())

    def test_invalid_hint_cannot_change_history(self):
        for bad in (Hint('x','a','GET',1,1),Hint('x','a','GET',None),
                    Hint('x','a',None,1),Hint('x','a','GET',False)):
            o = create(Observer)
            self.assertEqual(o.begin(0,(item('y'),bad),complete=True),(Decision(),)*2)
            self.assertFalse(o.valid)

    def test_derived_decision_does_not_vote(self):
        o = create(Observer)
        o.begin(1,(item(0,3,7),),complete=True)
        self.assertTrue(o.finish((Link('0','a'),)))
        o.ready['a'] = self.table
        self.assertEqual(o.begin(2,(Hint('x','a','GET',3,True),),complete=True),
                         (Decision(ALL,ALL,ALL,2),))
        self.assertTrue(o.finish((Link('x','b'),)))
        self.assertTrue(all(v.votes[-1]==ALL and v.end==1 for v in o.recent['b']))
        self.assertEqual(recent(o.windows['b'],3),{7})
