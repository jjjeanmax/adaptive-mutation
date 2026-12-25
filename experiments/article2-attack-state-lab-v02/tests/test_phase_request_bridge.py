import unittest

from phase_request_bridge import (ALL, LIMIT, History, Forecast, Observer, Record, consensus)
from phase_request_recovery import Missing
from phase_request_series import Link
from test_phase_request_continuity import tables
from test_phase_request_recurrence import item


LIMITS = (2000,)*5


def row(t, bit=2, *, hidden=False, method='GET', margin=0):
    return Record(item(t,method=method).query,t,bit,hidden,margin)


class TestBridge(unittest.TestCase):
    def test_expiry(self):
        for bit in (2,4,8,16,32):
            h = History().append(row(10,bit)).append(row(80,bit))
            self.assertEqual(h.predict(1509,LIMITS,0),(bit,bit))
            self.assertEqual(h.predict(1510,LIMITS,0),(bit,ALL))
            self.assertEqual(h.predict(1509,LIMITS,1),(bit,ALL))

    def test_hidden_never_extends_support(self):
        h = History().append(row(10)).append(row(20))
        self.assertEqual(h.predict(30,LIMITS,0),(2,2))
        gap = h.append(row(30,2,hidden=True))
        self.assertEqual(gap.predict(40,LIMITS,0),(ALL,ALL))
        again = gap.append(row(40))
        self.assertEqual(again.predict(50,LIMITS,0),(2,ALL))
        self.assertEqual(again.since,10)

    def test_unreliable_time_is_not_support(self):
        for t,margin in ((10,0),(11,2),(10+LIMIT,0),(10+LIMIT-1,2)):
            x = History().append(row(10,1)).append(row(t,1,margin=margin))
            self.assertEqual(x.predict(t+100,LIMITS,margin),(1,ALL))
        h = History().append(row(20,1)).append(row(30,1))
        self.assertEqual(h.predict(30+LIMIT,LIMITS,0),(ALL,ALL))
        self.assertEqual(h.predict(30+LIMIT-1,LIMITS,2),(ALL,ALL))

    def test_order_and_conflicts(self):
        a = History().append(row(10,1)).append(row(20,1))
        b = History().append(row(10,8)).append(row(20,8))
        for states in ((a,b),(b,a)):
            self.assertEqual(consensus(states,40,LIMITS),Forecast())
        for prior in (row(10,3),row(10,2),row(10,1,method='POST')):
            h = History().append(prior).append(row(20,1))
            self.assertEqual(consensus([a,h],30,LIMITS),Forecast(ALL,1,ALL))
        self.assertEqual(consensus([],30,LIMITS),Forecast())

    def test_assignment_lifetime_and_server_link(self):
        for ready in (True,False):
            obs = Observer(*tables(),LIMITS,prepared=ready)
            obs.support['a'] = frozenset((History().append(row(1,1)).append(row(10,1)),))
            self.assertEqual(obs.begin(20,(Missing('m','a'),),complete=True),
                             (Forecast(ALL,1,1),))
            self.assertTrue(obs.finish((Link('m','b'),)))
            self.assertEqual(obs.current,{})
            self.assertNotIn('a',obs.support)
            self.assertIn('b',obs.support)
            self.assertEqual(obs.begin(30,(Missing('n','b'),),complete=True),(Forecast(),))
            self.assertTrue(obs.finish((Link('n','b'),)))
            self.assertEqual(obs.begin(40,(Missing('x','a'),),complete=True),(Forecast(),))
            self.assertFalse(obs.valid)
            self.assertEqual(obs.support,{})

    def test_proof_required_on_every_group(self):
        obs = Observer(*tables(),LIMITS)
        self.assertEqual(obs.begin(1,(item(1),),complete=False),(Forecast(),))
        self.assertFalse(obs.finish((Link('1','a'),)))
        self.assertFalse(obs.valid)
        with self.assertRaises(ValueError):
            Observer(*tables(),LIMITS,uncertainty_ns=True)
