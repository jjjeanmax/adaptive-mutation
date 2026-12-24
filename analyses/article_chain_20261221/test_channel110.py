from pathlib import Path
import sys
import unittest
from contextlib import ExitStack

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'experiments'/'article2-attack-state-lab-v02'))
import channel110 as exp
from verify110 import keys, summarize, unpack
from test_parallel109 import evt


class TestEarly(unittest.TestCase):
    def test_roundtrip(self):
        rows=[[500000+i*200,(3,6,[(2,3,4)]),(3,4,[])] for i in range(477)]
        self.assertEqual(unpack(exp.compact(rows)),rows)
        with self.assertRaises(ValueError):
            unpack(exp.compact(rows+rows[-1:]))

    def test_alternate_order(self):
        for mode in exp.MODES:
            with ExitStack() as stack:
                wait=int(mode!='free')
                pipes=[stack.enter_context(exp.process('worker110.py',t,str(wait))) for t in exp.p.LANES]
                for child,t in zip(pipes,exp.p.LANES):
                    self.assertEqual(exp.parse(child.stdout.readline()),[t,bool(wait)])
                for n in (0,1):
                    session=exp.Observe(n,mode,pipes)
                    for i in range(4):
                        items=[(str(2*i),0,True,evt(.1),('s','x')),
                               (str(2*i+1),1,False,evt(.1),('s','x'))]
                        r=session.read(4+i,items,exp.now())
                        self.assertEqual([len(x['events']) for x in r],
                                         [0,2] if mode=='upstream' else [1,1])
                        self.assertEqual(session.conflicts,0 if mode=='upstream' else i+1)
                    self.assertEqual(session.read(8,[],exp.now())[0]['events'],[])
                    self.assertTrue(all(not c.open for c in session.channels))

    def test_unique(self):
        with self.assertRaises(ValueError):
            exp.commands([('k',0,False,{},None),('k',1,False,{},None)],'free')

    def test_scope_by_time(self):
        pair=[dict(events=[evt(t) for t in (.1,.2,.3,24)]),dict(events=[evt(.1)])]
        result,_=keys(1,pair,'ack')
        self.assertEqual(result[0],[['0'],['1']])
        self.assertEqual(result[1],[['2'],[]])
        self.assertEqual(result[3],[['3'],[]])
        self.assertEqual(sum(len(x) for batch in result for x in batch),4)

    def test_elapsed_summary(self):
        self.assertEqual(summarize([5,-3,2,7])['median_twice_ns'],7)
        self.assertEqual(summarize([5,-3,2])['median_twice_ns'],4)
        self.assertEqual(summarize(range(100))['p99_ns'],98)
