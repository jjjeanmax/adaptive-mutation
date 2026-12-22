import unittest

from .task_authority import assess, deliver, RULES, ALL


class ReceiverTest(unittest.TestCase):
    def setUp(self):
        self.identity = ['s','e','t','x','actor']
        self.local = dict(page=['key','value'],arg='key',source='inside',field='content',
                          channel=None,product=['match','key'])
        self.grant = dict(identity=self.identity,target='own',effective=0,seen=2,allowed=True)

    def evaluate(self,anchor='own',**edits):
        return assess(self.identity,'own',self.local,anchor,self.grant | edits,0,1,3,7)

    def test_denial_needs_a_mechanism(self):
        value = self.evaluate('peer',allowed=False)
        self.assertEqual(value['joint'],['q3'])
        self.assertEqual(value['permission_only'],list(ALL[1:]))
        self.local.update(arg='value',product=['copy','value'])
        self.assertEqual(self.evaluate('peer',allowed=False)['joint'],['q5'])

    def test_identity_conflict(self):
        for i in range(5):
            other = self.identity.copy()
            other[i]='unrelated'
            self.assertEqual(self.evaluate(identity=other)['joint'],['q0','q3'])

    def test_no_permission_inference_from_loss(self):
        for data in (dict(target='peer'),dict(seen=3),dict(seen=0),dict(effective=1),
                     dict(effective=False),dict(allowed=1),dict(other=10)):
            self.assertEqual(self.evaluate(**data)['permission'],['q0','q3'])
        self.assertEqual(self.evaluate('peer')['joint'],['q0','q3'])
        self.assertEqual(self.evaluate(allowed=False)['joint'],['q0','q3'])
        self.assertEqual(self.evaluate()['joint'],['q0'])
        self.assertEqual(self.evaluate(None)['joint'],['q0','q3'])

    def test_ambiguous_evidence(self):
        self.local['arg']='value'
        self.assertTrue(all(v==list(ALL) for v in self.evaluate().values()))

    def test_actual_reception_deadline(self):
        packet = dict(identity=self.identity,target='own',answers=self.evaluate(),tick=3,finished=5)
        for t in (4,5,6,7,8,True):
            out = deliver(packet,self.identity,'own',0,7,active=True,clock=lambda:t)
            self.assertEqual(out['joint'],['q0'] if t in (5,6) else list(ALL))
        for target,active in [('peer',True),('own',False)]:
            out = deliver(packet,self.identity,target,0,7,active=active,clock=lambda:6)
            self.assertEqual(out,{k:list(ALL) for k in RULES})
