"""Adversarial inputs for the reporting adapter. All calls are local categories."""
import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture337d as d
from phase_request_arrival import Call,Result,Seen
from phase_request_outcome_history import Note
from phase_request_handler_history import READ_REMOTE,DESCRIBE


class Fixed:
    disabled = False

    def __init__(self,v):
        self.v = v
        self.n = 0

    def issue(self,event,*,subtype=None):
        self.n+=1
        return self.v if self.n==1 else 1

    def finish(self,*args,**kwargs):
        return True


class Reset(unittest.TestCase):
    def probe(self,mode='prior',v=32,service=1,at=5,key='b',note=True,change=None,code=200):
        root = d.Restart(lambda:d.c.b.chain.Chain(Fixed(v)),mode)
        first = Call('0','b','GET',0,READ_REMOTE)
        root.issue((1,first,(),None,None,()))
        self.assertTrue(root.finish('0',ordinary=(Result('0','b',code,True),None,10)))
        second = Call('1',key,'GET',service,DESCRIBE)
        seen = (Seen('0','b',4),)
        notes = (Note('0','b','b',3,4,code==200),)
        root.issue((at,second,seen if note else (),None,change,notes if note else ()))
        self.assertTrue(root.finish('1',ordinary=(Result('1',key,200,False),None,10)))
        return root

    def test_only_one_reset(self):
        r=self.probe()
        self.assertTrue(r.reset)
        self.assertEqual(len(r.taken),2)
        self.assertEqual(r.issue((7,Call('0','b','GET',1,1),(),None,None,())),63)
        self.assertTrue(r.disabled)

    def test_eligibility(self):
        for args in [dict(service=0),dict(at=4),dict(at=1),dict(v=1),dict(note=False),
                     dict(change=(0,1,2)),dict(code=401),dict(mode='chain')]:
            self.assertFalse(self.probe(**args).reset)
        self.assertTrue(self.probe(mode='shape',v=1).reset)

    def test_bad_primary_stays_stopped(self):
        r=self.probe()
        r.issue((6,Call('2','b','POST',0,3),(),None,None,()))
        self.assertFalse(r.finish('2',authorizations=()))
        self.assertTrue(r.disabled)
        self.assertEqual(r.issue((7,Call('3','b','GET',0,1),(),None,None,())),63)


if __name__=='__main__':
    unittest.main()
