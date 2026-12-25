from time import perf_counter_ns as clock
import unittest
from unittest.mock import patch
import phase_request_checked as module
from phase_request_observer import Completion, Query
from phase_request_ready import PreparedObserver
from phase_request_switch import Switches


def new():
    t = [{(0,):(0,0,0,0,0,15)}]+[{} for _ in range(5)]
    return Switches(PreparedObserver((t,540000),{}))


def call(s,i,k):
    q = Query(str(i),'s',i,'GET')
    start = clock()
    return module.receive(s,s.version,i,q,q,start,True,s.owner,q,start,True,k,k),q


def init(s):
    first,q = call(s,0,4)
    if first!=63 or not s.finish(0,((Completion(q,'s',200),None),),complete=True):
        raise AssertionError('first event')


class Checked(unittest.TestCase):
    def test_missing_context_or_view(self):
        for what in ('history','view','both','negative','None','counter'):
            s = new()
            init(s)
            if what in ('history','both'):
                del s.history['s']
            if what in ('view','both'):
                del s.owner._views['s']
            if what in ('negative','None','counter'):
                s.history['s'] = {'negative':(-1,4),'None':None,'counter':(0,True)}[what]
            self.assertEqual(call(s,1,5)[0],63)
            self.assertFalse(s.valid)
            self.assertEqual(s.owner.pending,{})

    def test_fresh_not_lost(self):
        for func in (Switches.read,module._read):
            with patch.object(module,'_read',func):
                for k,expected in ((4,32),(5,35)):
                    s = new()
                    init(s)
                    self.assertEqual(call(s,1,k)[0],expected)
                    self.assertTrue(s.valid)

    def test_forged_initial_history_and_type(self):
        s = new()
        s.history['s'] = (3,1)
        self.assertEqual(call(s,0,5)[0],63)
        self.assertFalse(s.valid)
        class Other:
            @property
            def owner(self):
                raise AssertionError('wrong state type')
        self.assertEqual(module.receive(Other(),*([None]*12)),63)
