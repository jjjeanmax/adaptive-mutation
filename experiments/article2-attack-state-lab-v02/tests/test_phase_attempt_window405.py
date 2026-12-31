import unittest

from phase_attempt_window405 import AttemptWindow, Limit, eligible, Once


class AttemptTest(unittest.TestCase):
    def setUp(self):
        self.epoch=object()
        self.bound=Limit(self.epoch,2000)

    def issue(self,groups,*,epoch=None,step=5000,rank_gap=False,initial=200):
        a=AttemptWindow(self.epoch)
        a.pause(1,self.bound,self.epoch)
        a.resume(2)
        a.completed(0,'G',initial,3,4)
        t=5
        i=1
        hints=[]
        for group in groups:
            for op,code in group:
                a.completed(i+int(rank_gap),op,code,t,t+1)
                i+=1
                t+=2
            hints.append(a.pause(t,self.bound,epoch or self.epoch))
            a.resume(t+step)
            t+=step+1
        return hints

    def test_limit(self):
        self.assertFalse(eligible(2999,self.bound,self.epoch))
        self.assertTrue(eligible(3000,self.bound,self.epoch))
        self.assertFalse(eligible(3000,self.bound,object()))
        for v in (None,True,2000.0,0,-1):
            self.assertFalse(eligible(5000,Limit(self.epoch,v),self.epoch))

    def test_registry_not_decisive(self):
        for code in (200,0,None,409):
            self.assertEqual(self.issue([[('D',200)],[('C',404),('G',code)]]),[None,4])

    def test_missing_lone_response(self):
        self.assertEqual(self.issue([[('X',None)],[('C',200),('G',None)]],initial=None),[None,4])

    def test_hidden_restart(self):
        for hidden in (None,409):
            self.assertEqual(self.issue([[('D',200)],[('X',hidden),('G',200)],
                                         [('D',200),('G',200)],[('C',200),('G',200)]]),
                             [None,None,None,4])

    def test_unknown_at_decision(self):
        for val in (None,0,409):
            self.assertFalse(any(self.issue([[('D',200)],[('C',val),('G',200)]])))

    def test_incomplete_or_invalid(self):
        q=[[('C',200)],[('C',200),('G',200)]]
        for kwargs in (dict(rank_gap=True),dict(epoch=object()),dict(step=1),dict(initial=0)):
            self.assertFalse(any(self.issue(q,**kwargs)))
        for first in ('O','R','G'):
            self.assertFalse(any(self.issue([[(first,200)],*q])))

    def test_clock(self):
        a=AttemptWindow(self.epoch)
        with self.assertRaises(ValueError):
            a.completed(0,'G',200,3,3)
        self.assertFalse(a.live)

    def test_revocation(self):
        a=AttemptWindow(self.epoch)
        a.completed(0,'G',200,1,2)
        a.completed(1,'D',200,3,4)
        a.pause(6,self.bound,self.epoch)
        a.resume(4000)
        a.revoke()
        a.completed(2,'C',200,4010,4011)
        a.completed(3,'G',200,4013,4014)
        self.assertIsNone(a.pause(4016,self.bound,self.epoch))

    def test_repeat(self):
        self.assertEqual(self.issue([[('D',200)]]+[[('D',200),('G',200)]]*2),[None,4,None])
        v=Once()
        self.assertEqual(v.merge(None,4),4)
        self.assertIsNone(v.merge(4,4))
        self.assertEqual(v.merge(8,None),8)

    def test_no_purpose_from_identical_prefix(self):
        # The same operation may be a routine task. No intent flag is inferred.
        q=[[('D',200)],[('C',200),('G',200)]]
        self.assertEqual(self.issue(q)[-1]|1,5)
