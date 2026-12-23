from copy import deepcopy
from itertools import product
from unittest import TestCase

from policy40 import AGE, CHANNELS, PHASES, apply, consume, request_plan, resolve
from check_need import route


class Policy(TestCase):
    def setUp(self):
        self.plan = dict(ask=True,blind=['q0','q5'],pair=['q0','q5'],
                         key=['s','e','t','x','2'],ticket='a',start=3)
        self.event = [11,14,dict(key=list(self.plan['key']),ticket='a',
                                 armed=2,written=8,handled=13,objects=['A','B'],actual='B')]

    def test_selective_rule_conformance(self):
        job = dict(key=self.plan['key'],service=dict(selected='a',started=3))
        for op, chars in product(PHASES[1:],product('01?',repeat=4)):
            code = ''.join(chars)
            expected = route(op,code,'selective')
            options = {'0':['q0'],'1':[op],'?':['q0',op]}
            votes = {n:options[bit] for n,bit in zip(CHANNELS,chars)}
            plan, = request_plan(dict(rows=[job]),[dict(key=job['key'],answers=dict(votes,open=options['?']))])
            self.assertEqual((plan['ask'],tuple(plan['blind'])),(expected.query,expected.roles))

    def test_missing_late_or_foreign(self):
        self.assertEqual(resolve(self.plan,self.event,0,10,15),['q5'])
        for event in (None,[11,14,None],[11,15,self.event[2]]):
            self.assertEqual(resolve(self.plan,event,0,10,15),self.plan['blind'])
        for field,value in (('key',['s','e','t','x','1']),('key',['s','e','other','x','2']),
                            ('ticket','b'),('objects',['A','A']),('actual','outside'),
                            ('armed',3),('written',1),('handled',17),('label','q5')):
            e = deepcopy(self.event)
            e[2][field] = value
            self.assertEqual(resolve(self.plan,e,0,10,15),self.plan['blind'])

    def test_write_must_precede_original_observation(self):
        for t in (3,9,10,11,12,13):
            self.event[2]['written'] = t
            expected = ['q5'] if t < 10 else self.plan['blind']
            self.assertEqual(resolve(self.plan,self.event,0,10,15),expected)

    def test_opposite_and_consistent_false_observation(self):
        self.event[2]['objects'].reverse()
        self.assertEqual(resolve(self.plan,self.event,0,10,15),['q0'])

    def test_cutoff_at_deadline(self):
        key = self.plan['key']
        packet = dict(tick=8,issued=10,results=[dict(key=key,roles=['q5'])])
        self.assertEqual(consume(packet,key,0,AGE-1),['q5'])
        self.assertEqual(consume(packet,key,0,AGE),list(PHASES))
        self.assertEqual(apply(packet,key,0,AGE)['blind'],list(PHASES))
        self.assertEqual(resolve(self.plan,self.event,0,10,AGE),list(PHASES))
