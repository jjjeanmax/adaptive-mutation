from itertools import product
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score103
from choose103 import select, RULES
from phase_competing import Competing
from phase_monitor import Receiver,Monitor,ALL,STEP
from test_live98 import row
from test_monitor102 import convert
from live103 import Combined


class Compare(unittest.TestCase):
    def test_prefix(self):
        for m in RULES[3:]:
            for seq in product(((4,4,9999),(4,6,10000),(4,4,10000),(4,4,10001),
                                (6,6,-1),(5,5,940000)),repeat=4):
                policy = Competing(m)
                log,seen = [],{}
                for j,(x,y,p) in enumerate(seq):
                    log.append([0]*3+[x,y]+[0]*17+[p])
                    for start,q,_ in policy.update(('a','b'),j+4,x,y,0,support5=p,final=j==3):
                        self.assertNotIn(start-4,seen)
                        self.assertLessEqual(j+4-start,2)
                        seen[start-4] = j,q
                        # An emitted result must be stable as the prefix grows.
                        self.assertEqual(select(log,start-4,m),(j,q))
                self.assertEqual(seen,{i:select(log,i,m) for i in range(len(log))})

    def test_lost_while_waiting(self):
        policy = Competing('repeat')
        k = ('test','a')
        self.assertEqual(policy.update(k,4,4,4,900000,support5=10000),[])
        replies = policy.update(k,5,6,6,0,support5=-1,available=False)
        self.assertEqual(replies,[(4,6,'missing_source'),(5,6,'missing_source')])
        self.assertNotIn(k,policy.previous)
        self.assertEqual(policy.update(k,6,4,4,900000,support5=0,final=True),[(6,4,'observed')])
        self.assertNotIn(k,policy.previous)

    def test_threshold(self):
        p = Competing('cautious')
        k = ('a','b')
        for s in (-1,True,1000001,5.0):
            with self.assertRaises(ValueError):
                p.update(k,4,4,4,900000,support5=s)
        self.assertEqual(p.update(k,4,4,4,900000,support5=10000),[(4,6,'competing')])

    def test_receiver(self):
        def msg(t):
            return dict(session='s'*12,task='t'*12,mode='cautious',tick=t,final=False,
                        source='observed',responses=[[t,6,'competing']])
        rx=Receiver('cautious')
        self.assertEqual(rx.receive(msg(4),4*STEP).possible,ALL)
        self.assertEqual(rx.current('s'*12,'t'*12,9*STEP).reason,'expired')
        with self.assertRaises(ValueError):
            Receiver('agree').receive(dict(msg(4),mode='agree'),4*STEP)

    def test_transport(self):
        worker=Combined()
        single={m:Monitor(m) for m in RULES[3:]}
        for t in range(4,27):
            x=row(t,final=t==26,traffic=True,missing='auth' if t==7 else None)
            v=worker.update(x)
            for m,monitor in single.items():
                self.assertEqual(monitor.update(convert(x))['responses'],
                                 list(map(list,v['responses'][m])))

    def test_deadline(self):
        q = score103.START
        log = [[0,0,0,1,1],[0,0,0,2,2]]
        for delay,call in ((score103.DUE,1),(score103.DUE+1,6)):
            self.assertEqual(score103.replay(log,[q+delay,q+delay+1],'agree')[0][2],call)
        with self.assertRaises(ValueError):
            score103.replay(log,[q,q+1],'agree','damaged')
