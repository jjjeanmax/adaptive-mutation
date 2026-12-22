from copy import deepcopy
from hashlib import sha256
import unittest

from .task_reuse import identify, observe
from .relation import PHASES


def fp(data):
    return sha256(data).hexdigest()


class ReuseTest(unittest.TestCase):
    def setUp(self):
        self.key = dict(session='s',task='t',operation='o',version=1)
        self.rows = []
        def add(peer,**kwargs):
            n = len(self.rows)+1
            reply = dict(self.key,nonce=str(n),seq=n,local_ns=2*n,**kwargs)
            self.rows.append(dict(peer=peer,reply=reply,sent_ns=3*n,arrived_ns=3*n+1))
        add('grant',pairs=[[0,1],[2,3]],active=0)
        for i in range(2):
            raw = bytes(range(64*i,64*i+64))
            add('reader',op='deliver',resource='file',parts=i+1,data=raw.hex(),sha256=fp(raw))
            add('consumer',part=i+1,fingerprints=[fp(raw[28:32]),fp(raw[:4])])

    def test_swaps(self):
        for pos,label in (([0,28],'q0'),([32,28],'q3'),([0,60],'q5')):
            for n in (1,2):
                raw = bytes.fromhex(self.rows[2*n-1]['reply']['data'])
                self.rows[2*n]['reply']['fingerprints'] = [fp(raw[p:p+4]) for p in pos]
                result = observe(self.key,n,self.rows[:1+2*n],18,40)
                self.assertEqual(result['conditional'],label)
                self.assertEqual(result['phases'],list(PHASES))
                self.assertFalse(result['automatic_defender_action_authorized'])

    def test_conflicts(self):
        for i,k,v in ((2,'part',2),(2,'part',True),(4,'task','foreign'),(0,'active',True),
                      (4,'operation','neighbor'),(1,'version',2),(2,'nonce','1'),(4,'seq',1),
                      (0,'role','q5'),(4,'fingerprints',[fp(bytes(range(64,68))),fp(bytes(range(124,128)))])):
            data = deepcopy(self.rows)
            data[i]['reply'][k] = v
            self.assertFalse(observe(self.key,2,data,18,40)['valid'])
        for cut,t,ttl in ((4,18,40),(5,16,40),(5,18,15)):
            self.assertFalse(observe(self.key,2,self.rows[:cut],t,ttl)['valid'])

    def test_nonunique_and_invalid_operands(self):
        raw = bytes(range(64))
        for data, offsets in ((bytes(64),(0,28)),(raw,(0,0)),(raw,(32,60)),(raw,(0,12))):
            with self.assertRaises(ValueError):
                identify(data,[[0,1],[2,3]],0,[fp(data[p:p+4]) for p in offsets])
