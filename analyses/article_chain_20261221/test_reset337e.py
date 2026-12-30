"""Synthetic negative controls for isolated, successful, ordinary access."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture337e as d
from phase_request_arrival import Call,Result,Seen
from phase_request_outcome_history import Note
from phase_request_handler_history import READ_REMOTE,DESCRIBE,CATALOG,UNMAPPED


class Raw:
    disabled = False

    def __init__(self,masks):
        self.masks = iter(masks)

    def issue(self,event,*,subtype=None):
        return next(self.masks)

    def finish(self,*args,**kwargs):
        return True


def run(mode,masks,parts,skip=-1):
    m = d.Restart(lambda:d.c.b.chain.Chain(Raw(masks)),mode)
    seen = notes = ()
    out = []
    for j,(service,kind,status) in enumerate(parts):
        at = 1+3*j
        q = Call(str(j),'b','GET',service,kind)
        if j==skip:
            seen = notes = ()
        v = m.issue((at,q,seen,None,None,notes))
        out.append((v,m.reset))
        assert m.finish(q.token,ordinary=(Result(q.token,'b',status,kind==READ_REMOTE),None,10))
        seen = (Seen(q.token,'b',at+1),)
        notes = (Note(q.token,'b','b',at+1,at+1,status==200),)
    return out


class TestPair(unittest.TestCase):
    def test_matched_benign_history(self):
        parts = [(0,READ_REMOTE,200)]*2+[(1,DESCRIBE,200)]
        self.assertTrue(run('shape',(1,1,1),parts)[-1][1])
        self.assertFalse(run('prior',(1,1,1),parts)[-1][1])
        self.assertFalse(run('prior',(1,32,1),parts)[-1][1])
        self.assertTrue(run('prior',(32,32,1),parts)[-1][1])

    def test_links(self):
        parts = [(0,READ_REMOTE,200)]*2+[(1,DESCRIBE,200)]
        for skip in (1,2):
            self.assertFalse(run('shape',(32,32,1),parts,skip)[-1][1])
        for alt in [(1,READ_REMOTE,200),(0,CATALOG,200),(0,READ_REMOTE,401)]:
            self.assertFalse(run('prior',(32,32,1),[alt]+parts[1:])[-1][1])

    def test_denial_scope(self):
        a,b,c = (0,CATALOG,401),(0,UNMAPPED,401),(1,DESCRIBE,200)
        for policy in ('shape_set','prior_set'):
            self.assertEqual(run(policy,(2,2,1),[a,b,c])[-1][0],3)
            self.assertEqual(run(policy,(1,1,1),[a,b,c])[-1][0],1)
            self.assertEqual(run(policy,(2,2,1),[a,a,c])[-1][0],1)
            self.assertEqual(run(policy,(2,2,1),[a,(1,UNMAPPED,401),c])[-1][0],1)
            self.assertEqual(run(policy,(2,2,1),[a,b,c],skip=2)[-1][0],1)


if __name__=='__main__':
    unittest.main()
