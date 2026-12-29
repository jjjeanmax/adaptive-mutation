import unittest

from phase_request_arrival import Call, Seen
from phase_request_opening_scope import Change
from phase_request_outcome_history import Note
from phase_request_cadence import Cadence, Paced, STEP


class TestCadence(unittest.TestCase):
    def test_strict_prefix_and_quartile(self):
        c = Cadence()
        self.assertEqual([0,STEP,2*STEP,3*STEP,4*STEP,7*STEP],
                         [c.advance(t) for t in (0,10,30,60,100,190)])
        self.assertEqual(c.advance(190),7*STEP)
        self.assertEqual(c.map(130),5*STEP)
        self.assertEqual(5,len(c.gaps))
        self.assertEqual(100,c.ticks[-2])

    def test_scaling(self):
        x = [0,5,120,350,400,560,780,780,2600]
        u,v = Cadence(),Cadence()
        for t in x:
            self.assertEqual(u.advance(t),v.advance(10*t))
        for t in range(2601):
            self.assertEqual(u.map(t),v.map(10*t))

    def test_fixed(self):
        c = Cadence(fixed=True)
        for t in range(42):
            self.assertEqual(t*STEP,c.advance(t**2))
        self.assertEqual(32,len(c.gaps))

    def test_invalid_times(self):
        c = Cadence()
        for t in (-1,True,0.5):
            with self.assertRaises(ValueError):
                c.advance(t)
        c.advance(5)
        for t in (4,0):
            with self.assertRaises(ValueError):
                c.advance(t)
        with self.assertRaises(ValueError):
            c.map(6)
        self.assertEqual(c.map(2),2)

    def test_evidence(self):
        c = Cadence()
        c.advance(3)
        q = Call('t','k','GET',1,1)
        s = Seen('a','k',7)
        n = Note('a','k','k',5,7,True)
        msg = (11,q,(s,),(5,7),Change(1,5,7),(n,))
        at,call,seen,notice,change,batch = c.translate(msg)
        self.assertEqual((at,call),(3+STEP,q))
        self.assertEqual(seen[0].stamp,3+STEP//2)
        self.assertEqual(change.received,batch[0].received)
        self.assertEqual(notice,change[1:])
        self.assertEqual(batch[0].returned,3+STEP//4)
        for bad in (n._replace(token='z'), n._replace(returned=8), n._replace(received=11)):
            with self.assertRaises(ValueError):
                c.translate((*msg[:5],(bad,)))

    def test_cannot_reopen_after_wrong_order(self):
        class Model:
            disabled = False

            def issue(self,event,*,subtype):
                return 8

            def finish(self,*args,**kwargs):
                return True
        o = Paced(Model())
        for at,mask in ((4,8),(3,63),(6,63)):
            self.assertEqual(mask,o.issue((at,None,(),None,None,())))
            self.assertEqual(mask==8,o.finish('a'))

    def test_bounds(self):
        c = Cadence()
        for t in range(4096):
            c.advance(t)
        with self.assertRaises(ValueError):
            c.advance(4096)
