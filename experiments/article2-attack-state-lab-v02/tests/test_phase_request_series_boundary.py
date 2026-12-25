"""Directional service changes, hidden tied completions and coverage failures."""
import itertools
import unittest

from phase_request_series import Query, Intake, Link, ALL, Model as Base
from phase_request_series_boundary import History, Model, Observer, Estimate, valid_key


def call(n, verb='GET', service=1, key='a'):
    return Intake(Query(str(n),key,0,verb),service)


def model():
    first = History().append(call(0))
    one = first.append(call(1, service=2))
    tables = [{}, {}, {}]
    for state, phase in [(one,1), (one.append(call(2,'POST',2)),3),
                         (one.append(call(2,'POST',1)),5)]:
        for i, keys in enumerate(state.inputs()):
            if keys:
                tables[i].setdefault(keys[0], tuple(10*int(x==phase) for x in range(6)))
    return (Base([{}]*3, [500000]*3),Model(tables, [500000]*3))


class Boundary(unittest.TestCase):
    def test_initial_and_crossed(self):
        _,new = model()
        first = History().append(call(0))
        second = first.append(call(1, service=2))
        self.assertEqual(new.infer(first), (ALL,)*3)
        self.assertEqual(new.infer(first.append(call(1))), (ALL,)*3)
        self.assertEqual(new.infer(second), (2,2,ALL))
        self.assertEqual(new.infer(second.append(call(2,'POST',2))), (8,8,8))
        self.assertEqual(new.infer(second.append(call(2,'POST',1))), (32,8,32))

    def test_boundary_does_not_change_within_series(self):
        for bits in itertools.product((0,1), repeat=8):
            state = History()
            history = []
            for i, kind in enumerate(bits):
                item = call(i, 'POST' if kind else 'GET', (i//2)%2)
                if history and item.query.method!=history[-1].query.method:
                    expected = state.changes + (int(item.service!=history[-1].service),)
                else:
                    expected = state.changes
                state = state.append(item)
                history.append(item)
                self.assertEqual(state.changes, expected[-2:])
                for joint in state.inputs()[0]:
                    self.assertTrue(valid_key(joint,'joint'))

    def test_tied_calls_preserve_distinct_orders(self):
        for reverse in (True,False):
            obs = Observer(model())
            calls = (call(0),call(1,service=2))
            if reverse:
                calls = calls[::-1]
            self.assertEqual(obs.begin(0,calls,complete=True),(Estimate(),)*2)
            self.assertTrue(obs.finish((Link('0','a'),Link('1','a'))))
            self.assertEqual(len(obs.histories['a']),2)
            result = obs.begin(1,(call(2,'POST',2),),complete=True)[0]
            self.assertEqual(result.joint,8|32)
            self.assertEqual(result.previous,ALL)
            self.assertTrue(obs.finish((Link('2','b'),)))
            self.assertEqual(set(obs.histories),{'b'})
            self.assertEqual(obs.begin(2,(call(3),),complete=True),(Estimate(),))
            self.assertFalse(obs.valid)

    def test_saturated_service_count_still_keeps_last_service(self):
        h = History()
        for i in range(9):
            h = h.append(call(i,service=i))
        self.assertEqual(h.append(call(10,'POST',8)).changes,(0,))
        self.assertEqual(h.append(call(10,'POST',0)).changes,(1,))

    def test_cycle_bad_completion_missing_group(self):
        for links in ((Link('0','b'),Link('1','a')), (), None):
            obs = Observer(model())
            obs.begin(0,(call(0),call(1,key='b')),complete=True)
            self.assertFalse(obs.finish(links))
            self.assertEqual(obs.begin(1,(call(2),),complete=True),(Estimate(),))
        obs = Observer(model())
        self.assertEqual(obs.begin(0,(call(3),),complete=False),(Estimate(),))
        self.assertFalse(obs.valid)

    def test_tied_rotation_never_uses_future_link(self):
        for reverse in (False,True):
            obs = Observer(model())
            calls = (call(0),call(1,service=2,key='b'))
            if reverse:
                calls = calls[::-1]
            self.assertEqual(obs.begin(0,calls,complete=True),(Estimate(),)*2)
            self.assertTrue(obs.finish((Link('1','b'),Link('0','b'))))
            self.assertEqual(set(obs.histories),{'b'})
            value = obs.begin(1,(call(2,'POST',2,key='b'),),complete=True)[0]
            self.assertEqual(value.joint,8)

    def test_bad_key(self):
        for tag in ('boundary','joint','initial'):
            for bad in [None, ((),()), (((0,1,1,2),),()), (((0,2,2,2),),(True,)),
                        (((0,2,2,2),(1,3,2,1)),(2,))]:
                self.assertFalse(valid_key(bad,tag))
