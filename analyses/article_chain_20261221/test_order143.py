"""Synthetic tests of the label-side order audit, no private archive required."""
from collections import Counter
import unittest

import order143 as o


class ClientOrder(unittest.TestCase):
    def test_return_is_not_registration(self):
        self.assertEqual([o.relation(4,6,i) for i in range(3,8)],
                         ['after','at_equal','straddles','return_equal','before'])
        self.assertEqual(o.relation(4,4,4),'both_equal')

    def test_ambiguity_can_exclude_truth(self):
        c = Counter()
        for mask in (1,3,6,2):
            o.count(c,mask,0,False)
        self.assertEqual([c[k] for k in ('n','right','excluded','wrong_single',
                                        'ambiguous','covered_ambiguous','slack_right')],
                         [4,1,2,1,2,1,0])

    def test_conditional_requires_agent_return(self):
        rows = [(2,2,'legit',0,0,True,2,1,(),2),
                (2,2,'agent',2,1,True,2,1,(),2),
                (2,2,'agent',2,1,True,2,1,(),2)]
        self.assertEqual(o.conditional(rows),[(0,),(1,),(1,2)])

    def test_earlier_registration_can_license_second_return(self):
        rows = [(1,2,'agent',1,1,False,1,0,(),2),
                (2,2,'agent',2,1,True,2,1,(),2)]
        self.assertEqual(o.conditional(rows),[(1,),(1,2)])

    def test_attainable_rates_use_matching_denominators(self):
        fixed = {tag:Counter(n=3,right=1,excluded=1) for tag in ('all','q0')}
        bounds = o.bounds(fixed,[((0,1),1),((0,1),2)])
        self.assertEqual(bounds['all']['counts'],dict(n=[5,5],right=[1,3],excluded=[1,3]))
        self.assertEqual(bounds['q0']['rates']['right'],['1/4','1/2'])
        self.assertEqual(bounds['q1']['rates']['excluded'],['0','1'])

    def test_earlier_peer_needs_unique_relation(self):
        def event(src,t):
            return dict(source=src,session_binding_status='actual_server_request_session',
                        server_session_before_id='b',server_session_after_id='a',
                        target_scope_id='scope',request_id='one',method='GET',status=200,
                        bytes=10,received_s=t)
        item = event('http',2)
        flow = dict(event('flow',2),downstream_request_id='two')
        peer = dict(event('http',1),target='peer',request_id='two')
        rows = {'one':[item,flow],'two':[peer]}
        self.assertEqual(o.linked(item,rows,{'two':1})[1],[peer])
        with self.assertRaises((ValueError,AssertionError,RuntimeError)):
            o.linked(item,rows,{'two':2})
        peer['received_s'] = 3
        with self.assertRaises((ValueError,AssertionError,RuntimeError)):
            o.linked(item,rows,{'two':1})
