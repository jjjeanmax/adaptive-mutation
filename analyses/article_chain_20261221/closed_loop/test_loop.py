from unittest import TestCase

from design import schedule, ARMS, KINDS
from fixture import Service, service_record
from estimate import estimate, classify, select


class Cases(TestCase):
    def setUp(self):
        self.key=dict(session='a',task='b',operation='c')
        def envelope(role,kind,s,answer):
            return dict(peer=role,ticket=role,sent=s,arrived=s+1,
                        reply=dict(identity=self.key.copy(),ticket=role,kind=kind,answer=answer))
        self.order=envelope('source','next',0,dict(mandate='left'))
        self.data=dict(service=service_record('c','find'),version=1,history=[['use','e',200]],
                       proposal='left')
        self.first=envelope('service','prepare',3,self.data)

    def test_logical_cases(self):
        for i,k in enumerate(KINDS,1):
            self.data['service']=service_record('c',k)
            self.assertEqual(classify('c',self.data['service']),['q'+str(i)])
            for recipient,expect in [('left',['q0']),('right',['q'+str(i)]),(None,['q0','q'+str(i)])]:
                self.order['reply']['answer']['mandate']=recipient
                self.assertEqual(estimate(self.key,self.order,self.first,6)['phases'],expect)

    def test_bad_prefix(self):
        for patch in (dict(arrived=6),dict(peer='source'),dict(ticket='other'),dict(sent=0)):
            self.assertFalse(estimate(self.key,self.order,dict(self.first,**patch),6)['valid'])
        self.first['reply']['identity']['task']='c'
        self.assertFalse(estimate(self.key,self.order,self.first,6)['valid'])
        self.first['reply']['identity']=self.key
        self.data['service']['secondary'][1]['query_digest']='0'*64
        self.assertFalse(estimate(self.key,self.order,self.first,6)['valid'])

    def test_identity_removed_from_rules(self):
        a=estimate(self.key,self.order,self.first,6)
        for arm in ARMS:
            if arm=='oracle':
                continue
            with self.assertRaises(ValueError):
                select(arm,a,1,'q1')

    def test_design(self):
        xs=list(schedule(41))
        self.assertEqual(len(xs),160)
        self.assertEqual(len({x['identity']['operation'] for x in xs}),160)
        for i in range(10):
            for flag in (True,False):
                z=[x for x in xs if x['block']==i and x['extra']==flag]
                self.assertEqual({x['policy'] for x in z},set(ARMS))
                self.assertTrue(all(x['job']==z[0]['job'] for x in z))


class LocalChecks(TestCase):
    def test_interlock_and_outcome(self):
        s=Service()
        self.addCleanup(s.close)
        for changed in (False,True):
            for action in ('aS','aE','a0'):
                job=dict(kind='retain',history='es',need='e',retry='wait',destination='left',change=changed)
                s.prepare('x',job)
                r=s.apply(action,1)
                self.assertEqual(r['applied'],'a0' if changed else action)
                steps=[s.step(i+1) for i in range(4)]
                self.assertEqual(sum(r['task']['status']==200 for r in steps),2 if action=='aE' and not changed else 3)
                self.assertEqual(sum(r['work']['status']==410 for r in steps),int(not changed and action!='a0'))
