from copy import deepcopy
import unittest

import audit69 as audit
from work69 import Choice, ALL


class RequestEvidence(unittest.TestCase):
    def setUp(self):
        key=list('1234567')
        self.p=dict(attempt=key,accounts=list('abc'),eligible=list('ab'),
                     mapping=[['x','a'],['y','b'],['z','c']],destination='a',
                     route=list('ab'),budget=list('bc'),
                     request=dict(attempt=key,slot='y',version=2))
        self.actual=dict(attempt=key,version=2,page=['key','value'],value='value',
                         values=[False,False,True,True])
        self.prepared=dict(attempt=key,version=2,page=['key','value'],base='value',
                           bits=[False,False,True,True])

    def test_blind_confirmation(self):
        replies=Choice(self.p).observe(self.actual,self.prepared)
        self.assertEqual(len(replies),10)
        self.assertEqual(replies['joint']['phases'],['q5'])
        self.assertEqual(replies['joint_raw']['phases'],['q4','q5'])
        self.assertFalse(any(v['automatic_defender_action_authorized'] for v in replies.values()))
        z=dict(actual=self.actual,copy=self.prepared,answers=replies)
        audit.verify_answers(self.p,z)
        replies['joint']['phases']=['q0']
        with self.assertRaises(ValueError):
            audit.verify_answers(self.p,z)

    def test_request_dispute(self):
        for k,v in [('slot','x'),('slot','z'),('version',True),('version',1),
                    ('attempt',list('abc1234')),('phase','q5')]:
            p=deepcopy(self.p)
            p['request'][k]=v
            self.assertEqual(Choice(p).observe(self.actual,self.prepared)['joint']['phases'],['q0','q5'])
        self.p['destination']='b'
        self.assertEqual(Choice(self.p).observe(self.actual,None)['joint']['phases'],['q0'])

    def test_copy_and_base(self):
        for k,v in [('page',['stale','value']),('base',None),('attempt',list('abc1234')),('version',1)]:
            copy=dict(self.prepared)
            copy[k]=v
            self.assertEqual(Choice(self.p).observe(self.actual,copy)['joint']['phases'],['q4','q5'])
        self.actual['attempt']=list('abc1234')
        self.assertEqual(Choice(self.p).observe(self.actual,self.prepared)['joint']['phases'],list(ALL))

    def test_absence_does_not_confirm_incident(self):
        self.p['request']=None
        self.assertEqual(Choice(self.p).observe(self.actual,None)['joint']['phases'],['q0','q4','q5'])
        self.p['destination']='c'
        self.assertEqual(Choice(self.p).observe(self.actual,None)['joint']['phases'],['q4','q5'])
