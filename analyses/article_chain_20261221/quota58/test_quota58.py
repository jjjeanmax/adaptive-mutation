"""Protocol controls with generated examples, no observations from measured sessions."""
from copy import deepcopy
from unittest import TestCase

import run58 as trial
from guest58 import intent
from run58 import ALL, check, estimate, uid


def example(j=3, use=1):
    s=dict(key=[uid(),uid(),uid(),uid(),1,uid(),1],resource=uid(),nonce=uid(),
           accounts=[uid(),uid()])
    return dict(scope=s, order=dict(scope=s,owner=s['accounts'][1]),
                budget=dict(scope=s,account=s['accounts'][1],limit=20,spent=10,price=10),
                intent=intent(s,j,use),queue=intent(s,j,use))


class TestQuota(TestCase):
    def test_schedule(self):
        plan=trial.schedule()
        self.assertEqual(len(plan),480)
        self.assertGreaterEqual(sum(p[0][0]==p[1][0] for p in plan),240)
        self.assertEqual(sorted(r for pair in plan for r in pair),sorted(trial.grid()))

    def test_equal_limit_and_conflict(self):
        for j in range(1,6):
            for use in (0,1):
                m=example(j,use)
                q = 'q'+str(j)
                self.assertEqual(estimate(m,exercise=True)['answers']['queued'],['q0' if use else q])
                m['budget']['spent']+=1
                a=estimate(m,exercise=True)['answers']
                self.assertEqual(a['queued'],['q0',q])
                self.assertEqual(a['budget'],[q if use else 'q0'])
                m['order']=None
                self.assertEqual(estimate(m,exercise=True)['answers']['queued'],a['budget'])

    def test_closed_profile_only(self):
        m=example()
        for arg in (1, 'true', None, False):
            a=estimate(m,exercise=arg)
            self.assertFalse(a['automatic_defender_action_authorized'])
            self.assertTrue(all(len(v)==2 for v in a['answers'].values()))
        for invalid in (None, {}, dict(m, label='q3'), dict(m, exercise=True)):
            self.assertEqual(estimate(invalid,exercise=True)['answers']['queued'],list(ALL))

    def test_neighbor_and_replay(self):
        for src in ('intent','queue'):
            for key in ('nonce','key','accounts'):
                m=example()
                m[src]=deepcopy(m[src])
                m[src]['scope'][key]=example()['scope'][key]
                self.assertEqual(estimate(m,exercise=True)['answers']['queued'],list(ALL))

    def test_public_no_permission_even_when_channels_agree(self):
        m=example()
        for trial_in in (m, dict(m,queue=None),dict(m,budget=None), dict(m,order=None)):
            self.assertTrue(all(len(a)>1 for a in estimate(trial_in)['answers'].values()))
            self.assertFalse(estimate(trial_in,exercise=True)['automatic_defender_action_authorized'])

    def test_malformed_budget(self):
        m=example()
        for k,v in (('limit',True), ('spent',-1), ('price',0), ('account','')):
            a=estimate(dict(m,budget=dict(m['budget'],**{k:v})),exercise=True)
            self.assertEqual(a['answers']['budget'],['q0','q3'])
