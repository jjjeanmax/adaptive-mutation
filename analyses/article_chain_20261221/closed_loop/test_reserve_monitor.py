from copy import deepcopy
from unittest import TestCase
from collections import Counter
import fixture

from reservation.layout import schedule, ARMS
from reservation.monitor import estimate, action, view


def observation(job):
    who = job['identity']
    target = job['job']['target']
    def r(i,peer,kind,answer):
        return dict(ticket=str(i), peer=peer,sent=i*2, arrived=i*2+1, inputs=job,
                    reply=dict(kind=kind, ticket=str(i),identity=who,answer=answer))
    first = dict(history=[['use','e',200],['advertise','s',200]],
                 refresh=[['s',200]], latency=1, version=1, target=target,
                 service=fixture.service_record(who['operation'],job['job']['kind']))
    return view(r(1,'source','next',job),r(2,'service','prepare',first),
                r(3,'recorder','reserve',dict(box=target,count=0)))


class Monitor(TestCase):
    def setUp(self):
        self.items = list(schedule(417))
        self.job = next(x for x in self.items if x['case']=='steady' and x['extra'])
        self.who = self.job['identity']
        self.view = observation(self.job)

    def test_blind(self):
        self.assertEqual(len({(v['policy'],v['case'],v['block'],v['extra']) for v in self.items}),800)
        self.assertEqual(set(self.view[0]['reply']['answer']),{'grant'})
        for row in self.view:
            self.assertNotIn('inputs',row)
        other = deepcopy(self.job)
        other.update(case='different',policy='reactive',extra=False,reference='q0')
        other['job'].update(keep='s', after='both')
        self.assertEqual(estimate(self.who,self.view,9), estimate(self.who,observation(other),9))

    def test_bad_evidence(self):
        for i,k,v in [(0,'ticket','wrong'), (2,'arrived',9), (0,'sent',True)]:
            window = deepcopy(self.view)
            window[i][k] = v
            self.assertFalse(estimate(self.who,window,9)['valid'])
        window = deepcopy(self.view)
        window[2]['reply']['identity']=dict(self.who,task='other')
        self.assertFalse(estimate(self.who,window,9)['valid'])
        self.assertFalse(estimate(self.who,self.view,250000002)['valid'])

    def test_conflict_and_missing(self):
        for x in self.items:
            if x['case'] in ('missing','conflict') and x['policy']=='linked':
                obs = observation(x)
                answer = estimate(x['identity'],obs,9)
                self.assertEqual(len(answer['phases']),2)
                self.assertIn(x['reference'],answer['phases'])
                for arm in ARMS:
                    self.assertEqual(action(arm,x['identity'],obs,9,answer,1),'a0')

    def test_same_visible_inputs_limit(self):
        self.assertEqual(Counter(x['reference'] for x in self.items)['q0'],400)
        for arm in ('linked','direct'):
            r = estimate(self.who,self.view,9)
            self.assertEqual(r['phases'],[self.job['reference']])
            self.assertEqual(action(arm,self.who,self.view,9,r,1),'aE')
            v = deepcopy(self.view)
            v[1]['reply']['answer']['refresh']=[]
            r = estimate(self.who,v,9)
            self.assertIsNone(r['dependency'])
            self.assertEqual(action(arm,self.who,v,9,r,1),'a0')
