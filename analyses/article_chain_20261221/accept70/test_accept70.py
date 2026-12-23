import unittest

import audit70 as audit
from guest70 import Choice


class Exercise(unittest.TestCase):
    def setUp(self):
        key=list('1234567')
        index=dict(attempt=key,revision=9,transfer='x1')
        ack=dict(index,unit='a',active=True)
        self.p=dict(attempt=key,accounts=list('abc'),eligible=list('ab'),
                     mapping=[['x','a'],['y','b'],['z','c']],destination='a',
                     route=list('ab'),budget=list('bc'),
                     request=dict(attempt=key,slot='y',version=2),
                     receipts=[[1,'dispatch',index],[2,'accepted',ack],[4,'reread',dict(ack)]])
        self.actual=dict(attempt=key,version=2,page=['key','value'],value='value',at=5,
                         values=[False,False,True,True])
        self.prepared=dict(attempt=key,version=2,page=['key','value'],base='value',at=3,
                           bits=[False,False,True,True])

    def run_one(self):
        answers=Choice(self.p).observe(self.actual,self.prepared,6)
        z=dict(actual=self.actual,copy=self.prepared,answers=answers,receipt=6)
        audit.verify_answers(self.p,z)
        self.assertFalse(any(q['automatic_defender_action_authorized'] for q in answers.values()))
        return {k:d['phases'] for k,d in answers.items()}

    def test_changed_request(self):
        table=self.run_one()
        self.assertEqual(table['reread'],['q0'])
        self.assertEqual(table['previous'],['q5'])
        self.assertEqual(table['combined'],['q0','q5'])

    def test_withdrawn_and_missing(self):
        self.p['receipts'][2][2]['active']=False
        self.assertEqual(self.run_one()['reread'],['q0','q5'])
        self.p['receipts'].pop(1)
        self.assertEqual(self.run_one()['reported'],['q0','q5'])

    def test_common_error_can_survive(self):
        for x in self.p['receipts'][1:]:
            x[2]['unit']='b'
        self.assertEqual(self.run_one()['combined'],['q5'])

    def test_plan(self):
        self.assertEqual(len(set(map(tuple,audit.grid()))),2880)
