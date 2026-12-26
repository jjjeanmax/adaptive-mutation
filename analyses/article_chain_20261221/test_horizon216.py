from collections import Counter
import json
import unittest

import horizon216 as m


class HorizonTests(unittest.TestCase):
    def setUp(self):
        self.a = dict(method='GET',path='/',status=200,target='a',
                      server_session_after_id='s',received_s=0)
        self.b = dict(method='GET',target='b',server_session_before_id='s',
                      received_s=.25,occurred_s=.24)

    def test_strict_return_and_closed_lookback(self):
        a,b = self.a,self.b
        good = [(a,m.clock(.23))]
        self.assertEqual(m.candidates(good,b),good)
        for t in (.24,.245):
            self.assertFalse(m.candidates([(a,m.clock(t))],b))
        for t in (0,.250000001):
            self.assertFalse(m.candidates(good,dict(b,received_s=t)))

    def test_all_earlier_replies_same_scope(self):
        good = [(self.a,m.clock(.1)),(dict(self.a,path='/info'),m.clock(.12))]
        bad = [dict(self.a,**delta) for delta in (
            {'method':'POST'},{'path':'/other'},{'target':'b'},
            {'status':400},{'server_session_after_id':'different'})]
        prior = good+[(a,m.clock(.13)) for a in bad]
        self.assertEqual(m.candidates(prior,self.b),good)
        self.assertEqual(m.candidates(prior[::-1],self.b),good[::-1])
        self.assertFalse(m.candidates(prior,dict(self.b,method='POST')))

    def test_ignores_labels_and_future_status(self):
        a = dict(self.a,phase=5,task='arbitrary')
        prior = [(a,m.clock(.1))]
        for phase in range(6):
            b = dict(self.b,phase=phase,actor='anything',status=401,returned=.26)
            self.assertEqual(m.candidates(prior,b),prior)

    def test_uniform_delay_edge(self):
        d = m.ceiling([10,14,12,12,13],3)
        self.assertEqual((d['lag_strictly_below'],d['at_boundary'],d['one_tick_below']),(12,2,4))
        for bad in (0,3):
            with self.assertRaises(ValueError):
                m.ceiling([10,20],bad)

    def test_pairing_without_replacement(self):
        d = m.paired(Counter(a=4,b=7),Counter(a=9,b=2,c=30))
        self.assertEqual(d,dict(shared_descriptions=2,first_q1=11,regular_q0=11,
                                possible_pairs_without_replacement=6))

    def test_published_horizons(self):
        d = json.loads((m.HERE/'horizon216.json').read_bytes())
        q = d['counts']['first_q1']
        self.assertEqual([q[k] for k in ('total','unique_A','in_214_unique',
                         'positive_after_B','unique_positive_after_B')],[28,25,18,3,2])
        regular = d['counts']['regular_q0']
        self.assertEqual([regular[k] for k in ('total','reads','unique_A','multiple_A')],
                         [4319,2638,302,1])
        self.assertEqual(d['unique_pairs']['possible_pairs_without_replacement'],10)
        self.assertEqual(d['phase']['A_received_on_boundary'],21)
        self.assertEqual(d['phase']['A_received_before_boundary'],4)
        self.assertEqual(d['phase']['A_return_on_boundary'],25)
        self.assertEqual([d['before_B'][k] for k in ('target','at_boundary','one_tick_below')],
                         [23,19,23])
        self.assertEqual(d['before_B']['lag_strictly_below'],15999999945052000000)
        for key in ('actual_delivery','actual_use','task_link','external_incidents'):
            self.assertIsNone(d[key])
