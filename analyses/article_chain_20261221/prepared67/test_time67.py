import json
import unittest
from itertools import product
from queue import SimpleQueue
from threading import Event

import timing67 as t
import warm67 as w
from compare67 import validate
from guest67 import probe


class TestTime(unittest.TestCase):
    def test_same_probes(self):
        for kind,impl,const in product(range(1,6),('sql','python'),(False,True)):
            k,v='a','from_a_to_b'
            fn=w.bind(impl,kind,const,k)
            gate=Event()
            gate.set()
            src=SimpleQueue()
            src.put((k,v))
            out=SimpleQueue()
            r=dict(attempt=['x'])
            w.prepared(r,fn,False,src,out,gate)
            self.assertEqual(out.get()['values'],probe(fn,k,v))
            self.assertIsNone(out.get())

    def test_redelivery(self):
        h=json.loads(t.read('smoke','plan.json'))
        owner=list(map(json.loads,t.read('smoke','owner.jsonl').splitlines()))
        prev=[0,0]
        for n,row in enumerate(t.inputs('smoke')):
            for tag,compute in [('cold',w.prior.deliver),('warm',w.warm)]:
                start=t.now()
                event,records=compute(row)
                trial=json.loads(t.wire(dict(variant=tag,times=[start,t.now(),start,t.now()],
                                             event=event,records=records)))
                validate(trial,row,owner[2*n:2*n+2],h['lanes'][n],prev)
                trial['records'][0]['read']=0
                with self.assertRaises(ValueError):
                    validate(trial,row,owner[2*n:2*n+2],h['lanes'][n],[0,0])


if __name__=='__main__':
    unittest.main()
