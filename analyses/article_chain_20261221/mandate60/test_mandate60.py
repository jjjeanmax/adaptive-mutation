"""Protocol controls with generated examples, not evidence from measured tasks."""
from copy import deepcopy
from unittest import TestCase
import audit60
import run60 as t
from test_quota58 import example
from workflow_phase_review.task_dispute import predict


def sample(j=3, use=1):
    p=example(j,use)
    s=p['scope']
    return dict(proposal=p,live=dict(scope=s,revision=1,request=deepcopy(p['intent'])),
                debit=dict(scope=s,account=s['accounts'][1],before=10,after=20,cost=10))


class Ownership(TestCase):
    def score(self, p, k='dispute'):
        a=predict(p,k,exercise=True)
        self.assertFalse(a['automatic_defender_action_authorized'])
        return a['phases']

    def test_schedule(self):
        plan=t.schedule()
        self.assertEqual(len(plan),900)
        self.assertEqual(sorted(r for pair in plan for r in pair),sorted(t.grid()))
        self.assertEqual(len(t.FAULTS),30)

    def test_same_operation_both_purposes(self):
        for j in range(1,6):
            for m in t.ARMS:
                self.assertEqual(self.score(sample(j),m),['q0'])
                self.assertEqual(self.score(sample(j,0),m),['q'+str(j)])

    def test_limit_conflict(self):
        p=sample()
        p['proposal']['budget']['limit']=10
        self.assertEqual(self.score(p),['q0','q3'])
        self.assertEqual(self.score(p,'ledger'),['q0'])
        self.assertEqual(self.score(p,'reconstruction'),['q3'])

    def test_error_in_both_original_copies(self):
        p=sample()
        for k in ('queue','intent'):
            p['proposal'][k]['destination']=p['proposal']['scope']['accounts'][0]
        self.assertEqual(self.score(p),['q0','q3'])
        self.assertEqual(self.score(p,'reconstruction'),['q3'])
        self.assertEqual(self.score(p,'ledger'),['q0'])
        # A revision-only check cannot detect the wrong reconstructed destination.
        a=t.envelope_for(p,'reconstruction')
        self.assertEqual(t.evaluate_at_pickup(a['scope'],p['live'],a),dict(version=True,exact=False))
        p['live']['request']=deepcopy(p['proposal']['intent'])
        self.assertEqual(self.score(p),['q3'])

    def test_version_change_and_replacement(self):
        p=sample()
        a=t.envelope_for(p,'dispute')
        guard=lambda doc:t.evaluate_at_pickup(a['scope'],doc,a)
        self.assertEqual(guard(p['live']),dict(version=True,exact=True))
        self.assertEqual(guard(t.amend(p['live'],'cancel')),dict(version=False,exact=False))
        switched=t.amend(p['live'],'switch')
        self.assertEqual(guard(switched),dict(version=False,exact=False))
        self.assertEqual(guard(dict(switched,revision=1)),dict(version=True,exact=False))
        self.assertEqual(self.score(dict(p,live=switched)),['q3'])
        self.assertEqual(guard(sample()['live']),dict(version=False,exact=False))

    def test_published_mode_and_extra_fields(self):
        p=sample()
        for k in t.ARMS:
            self.assertEqual(predict(p,k)['phases'],list(t.ALL))
            for bad in (None, {}, dict(p,owner=0),dict(p,truth='q3')):
                self.assertEqual(self.score(bad,k),list(t.ALL))
        for bad in (None, True, 0, '1'):
            self.assertEqual(self.score(dict(p,live=dict(p['live'],revision=bad))),list(t.ALL))

    def test_lost_and_foreign(self):
        p=sample()
        for bad in (None,sample()['live']):
            q=dict(p,live=bad)
            self.assertEqual(self.score(q),list(t.ALL))
            a=t.envelope_for(q,'reconstruction')
            self.assertEqual(t.evaluate_at_pickup(a['scope'],p['live'],a),dict(version=False,exact=False))
        self.assertEqual(self.score(dict(p,debit=None)),['q0'])
        self.assertEqual(self.score(dict(p,debit=sample()['debit'])),list(t.ALL))

    def test_time_cut(self):
        row=dict(truth='q0',arms={'dispute':['q0']},age=1,lead=1,margin=1)
        for key,value in [('age',250_000_000),('lead',0)]:
            late=dict(row,**{key:value})
            self.assertFalse(audit60.in_time(late))
            self.assertEqual(audit60.assess([late],'dispute')['current'],0)
