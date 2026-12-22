"""Contract tests with artificial time and observations. No incident labels."""
from copy import deepcopy
import unittest

from . import test_task_lineage as t
from .task_destination import observe
from .relation import PHASES


def example(code='q5'):
    batch = t.sample(code)
    full = t.decide(batch)
    for k in ('orders','anchors'):
        t.find(batch,k)['items'] = []
    pair = t.decide(batch)
    identity = dict(session='session',task='job',version=1,operation='op-job-1',root='job-1-invocation')
    def msg(peer,action,when,**fields):
        return dict(peer=peer,sent_ns=when-1,arrived_ns=when,
                    reply=dict(identity,op=action,nonce=action,**fields))
    return [pair,full,msg('sink','open',4,dev=8,ino=10),msg('handle_audit','audit',5,dev=8,
            ino=10,directory='review'),msg('worker','page',7)]


class TestDestination(unittest.TestCase):
    def test_six_conditional_roles_and_consensus(self):
        for code in PHASES[1:]:
            batch = example(code)
            self.assertEqual(observe(*batch,max_age_ns=40,require_agreement=True)['phases'],[code])
            batch[3]['reply']['directory']='local'
            r = observe(*batch,max_age_ns=40)
            self.assertEqual(r['phases'],['q0'])
            self.assertFalse(r['actionable'])
            self.assertEqual(observe(*batch,max_age_ns=40,require_agreement=True)['phases'],['q0',code])

    def test_foreign_or_missing(self):
        batch = example()
        for i in (2,3,4):
            for k in batch[i]['reply']:
                with self.subTest(i=i,k=k):
                    b = deepcopy(batch)
                    b[i]['reply'][k] = None
                    self.assertGreater(len(observe(*b,max_age_ns=40)['phases']),1)
        batch[3] = None
        self.assertEqual(observe(*batch,max_age_ns=40)['phases'],['q0','q5'])

    def test_age_order_and_cut(self):
        for i,field,value in [(2,'arrived_ns',6),(3,'sent_ns',1),(3,'arrived_ns',10),
                              (3,'peer','sink'),(4,'arrived_ns',8),(4,'sent_ns',2)]:
            b = example()
            b[i][field] = value
            self.assertGreater(len(observe(*b,max_age_ns=40)['phases']),1)
        self.assertGreater(len(observe(*example(),max_age_ns=6)['phases']),1)

    def test_bad_evidence_is_never_an_action(self):
        for field in ('lineage_status','service_status','work_evidence_used','snapshot_ns','queue_status'):
            b = example()
            b[0][field] = None
            self.assertEqual(observe(*b,max_age_ns=40)['phases'],list(PHASES))
        b = example()
        b[1]['task_id']='neighbor'
        self.assertEqual(observe(*b,max_age_ns=40,require_agreement=True)['phases'],['q0','q5'])
