import unittest

from phase_request_transition import Query, Transition, ServiceCall, ALL


class TestPhaseTransition(unittest.TestCase):
    def make(self,phase):
        t = Transition()
        for i in range(4):
            q = Query(str(i),'a',0 if phase==3 else i%2,'POST')
            w = ('auth',i==3) if phase==3 else ('flow',True) if i%2 else (None,None)
            t.commit(i,(ServiceCall(q,'a',*w),))
        return t

    def test_mask(self):
        for phase in (3,5):
            t = self.make(phase)
            q = Query('new','a',2,'GET')
            self.assertEqual(t.refine(4,q,ALL,2),1<<phase)
            self.assertEqual(t.refine(4,q,1,2),1)
            self.assertEqual(t.refine(4,q,3,2),3)
            self.assertEqual(t.refine(4,q._replace(before='other'),ALL,2),ALL)
            self.assertEqual(t.refine(3,q,ALL,2),ALL)

    def test_horizon(self):
        t = self.make(5)
        for i in range(4,17):
            q = Query(str(i),'a',i,'GET')
            for n in (2,12):
                self.assertEqual(t.refine(i,q,ALL,n),32 if i-4<n else ALL)
            t.commit(i,(ServiceCall(q,'a','flow',True),))

    def test_loss(self):
        t = self.make(5)
        q = Query('new','a',2,'GET')
        t.commit(4,(ServiceCall(q,'b',None,None),))
        self.assertEqual(t.refine(5,q._replace(before='b',request='other'),ALL,2),ALL)
        self.assertEqual(t.refine(5,q,1,2),ALL)

    def test_ambiguous_binding(self):
        t = self.make(3)
        q = Query('new','a',2,'GET')
        t.commit(4,(ServiceCall(q,'b','flow',True),ServiceCall(q,'b','flow',True)))
        self.assertFalse(t.valid)
