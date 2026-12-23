from copy import deepcopy
from unittest import TestCase
import run59 as t
from test_quota58 import example


def sample():
    p=example()
    s=p['scope']
    return dict(proposal=p,live=dict(scope=s,revision=1,request=p['intent']),
                debit=dict(scope=s,account=s['accounts'][1],before=103,after=113,cost=10))


class LocalReader(TestCase):
    def score(self, p, k='ledger'):
        a=t.estimate_local(p,k,exercise=True)
        self.assertFalse(a['automatic_defender_action_authorized'])
        return a['phases']

    def test_population(self):
        plan=t.schedule()
        self.assertEqual(len(plan),720)
        self.assertEqual(sorted(r for pair in plan for r in pair),sorted(t.grid()))

    def test_live_change(self):
        p=sample()
        self.assertEqual(self.score(p),['q0'])
        p['live']=t.amend(p['live'],'switch')
        self.assertEqual(self.score(p),['q3'])
        self.assertEqual(self.score(p,'queued'),['q0'])
        p['live']=t.amend(p['live'],'cancel')
        self.assertEqual(self.score(p),list(t.ALL))

    def test_unmatched_and_bad_units(self):
        p=sample()
        self.assertEqual(self.score(dict(p,live=sample()['live'])),list(t.ALL))
        self.assertEqual(self.score(dict(p,debit=sample()['debit'])),list(t.ALL))
        for value in (True,114,102,-1):
            p['debit']['after']=value
            self.assertEqual(self.score(p),list(t.ALL))

    def test_loss_and_conflict(self):
        p=sample()
        p['debit']=None
        self.assertEqual(self.score(p),['q0'])
        p['proposal']['budget']['spent']+=1
        self.assertEqual(self.score(p),['q0','q3'])

    def test_always_passive(self):
        for arm in t.ARMS:
            for x in (sample(),None,{},dict(sample(),label='q0')):
                self.assertEqual(t.estimate_local(x,arm)['phases'],list(t.ALL))
        self.assertEqual(self.score(dict(sample(),label='q0')),list(t.ALL))

    def test_error_still_possible(self):
        p=deepcopy(sample())
        p['debit']['after']=103
        self.assertEqual(self.score(p),['q3'])
        self.assertEqual(self.score(p,'dispatch'),['q0'])
