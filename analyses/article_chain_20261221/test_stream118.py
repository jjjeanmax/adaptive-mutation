from pathlib import Path
import sys
import unittest
sys.path.insert(0,str((Path(__file__).resolve().parent/'../../experiments/article2-attack-state-lab-v02').resolve()))
from phase_invocation_stream import CallStream,CallConsumer,Invocation,ALL
from phase_monitor import STEP
from test_export105 import inputs


class Consumer(unittest.TestCase):
    def setUp(self):
        self.pair=('s'*12,'a'*12)
        self.x=Invocation(*self.pair,1,'x'*12)
        self.y=Invocation(*self.pair,2,'y'*12)
        self.rx=CallConsumer(*self.pair)
        self.start=2_000_000_000
        self.at=self.start+4*STEP
        self.rx.begin(self.x,self.start,self.start)

    def packet(self,key,tick=4,q=4):
        return dict(invocation=key,packet=dict(session=key.session,task=key.call,tick=tick,
            source='observed',mode='agree',responses=[[tick,q,'observed']],final=False))

    def test_expiry_and_owner(self):
        self.assertTrue(self.rx.receive(self.packet(self.x),self.at+2))
        self.assertEqual(self.rx.current(self.x,self.at+3).possible,(4,))
        for owner in (self.y,None,self.x._replace(serial=True),self.x._replace(task='b'*12)):
            self.assertEqual(self.rx.current(owner,self.at+3).possible,ALL)
        self.assertEqual(self.rx.current(self.x,self.at+4).request_ns,self.at)
        self.assertEqual(self.rx.current(self.x,self.at+250_000_000).possible,ALL)

    def test_new_start_and_old_reply(self):
        self.rx.receive(self.packet(self.x),self.at+2)
        self.rx.begin(self.y,self.at+4,self.at+5)
        self.assertFalse(self.rx.receive(self.packet(self.x,5),self.at+STEP))
        self.assertEqual(self.rx.current(self.x,self.at+STEP).possible,ALL)
        self.assertEqual(self.rx.current(self.y,self.at+STEP).possible,ALL)
        self.assertTrue(self.rx.receive(self.packet(self.y,q=3),self.at+4*STEP+4))
        self.assertEqual(self.rx.current(self.y,self.at+4*STEP+4).possible,(3,))

    def test_end_and_reuse(self):
        self.assertFalse(self.rx.end(self.y,self.at))
        self.assertTrue(self.rx.end(self.x,self.at))
        self.assertFalse(self.rx.receive(self.packet(self.x),self.at))
        for key in (self.x,self.y._replace(serial=1),self.y._replace(call=self.x.call)):
            with self.assertRaises(ValueError):
                self.rx.begin(key,self.at,self.at)

    def test_no_substitution(self):
        p=self.packet(self.x)
        p['packet']['task']=self.y.call
        with self.assertRaises(ValueError):
            self.rx.receive(p,self.at)
        self.assertEqual(self.rx.current(self.x,self.at).possible,ALL)

    def test_clock_goes_backwards(self):
        self.rx.current(None,self.at)
        with self.assertRaises(ValueError):
            self.rx.receive(self.packet(self.x),self.at-1)

    def test_two_live_tasks_repeated_episodes(self):
        for mode in ('agree','confirm'):
            engine=CallStream(mode)
            for serial in (1,2):
                assigned={}
                for name in ('a','b'):
                    c=Invocation('s'*12,name*12,serial,name*12+str(serial))
                    engine.begin(c)
                    assigned[c.task]=c
                for r in inputs():
                    key=assigned[r['task']]
                    out=engine.update(key,r)
                    self.assertEqual(out['invocation'],key)
                    self.assertEqual(out['packet']['task'],key.call)
                self.assertEqual(engine.live,{})
                with self.assertRaises(ValueError):
                    engine.begin(key)
                with self.assertRaises(ValueError):
                    engine.update(key,r)
