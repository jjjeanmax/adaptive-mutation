from hashlib import sha256
from unittest import TestCase

from . import eve_rows as trial
from ..task_fields import decision, keep, locate


class Fields(TestCase):
    def setUp(self):
        self.key = dict(session='s',task='t',version=1,operation='o')
        def frame(peer,index,**body):
            reply = dict(self.key,nonce=str(index),**body)
            return dict(peer=peer,reply=reply,sent_ns=index,arrived_ns=index)
        self.grant = frame('grant',0,allowed=[0,1])
        self.prefix = []
        for i in (1,2):
            data = bytes(range(64*(i-1),64*i))
            self.prefix.append((frame('reader',i*2,op='deliver',parts=i,resource='file',
                                      data=data.hex(),sha256=sha256(data).hexdigest()),
                                frame('open',i*2+1,part=i,stored=[data[12:16].hex(),data[32:36].hex()])))

    def test_strict_delivery(self):
        for tick, ttl in ((5,10),(10,10)):
            self.assertFalse(decision(self.key,self.grant,self.prefix,tick,ttl)['valid'])
        self.prefix[0][1]['reply']['stored'][0]='00000000'
        self.assertFalse(decision(self.key,self.grant,self.prefix,7,10)['valid'])

    def test_controls(self):
        other = dict(self.grant,reply=dict(self.grant['reply'],task='u',allowed=[2,3]))
        out = trial.assess(self.key,[self.grant,other],0,self.prefix,7)
        self.assertEqual(out['scoped']['cautious'],['q3'])
        self.assertEqual(out['wrong']['cautious'],['q5'])
        self.assertFalse(out['foreign']['valid'])
        self.assertFalse(out['scoped']['automatic_defender_action_authorized'])
        self.assertEqual(len(out['scoped']['phases']),6)

    def test_ambiguous_origins(self):
        with self.assertRaises(ValueError):
            locate(bytes(64),['00000000','00000001'])
        self.assertEqual(keep(bytes(range(64)),['00010203','2c2d2e2f'],[0,1]),['00010203'])
