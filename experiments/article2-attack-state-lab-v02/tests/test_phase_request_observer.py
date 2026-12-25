import unittest

from phase_request_observer import Answer, Observer, Witness, Query, Completion, ALL, combine


class ObserverContract(unittest.TestCase):
    def setUp(self):
        self.q = Query('0','s',0,'POST')
        self.p = Observer(([{} for _ in range(6)],530000),{})
        self.item = Completion(self.q,'s',200,False)
        self.w = Witness(self.q,'s',1,'auth',False)

    def test_purpose_not_in_evidence(self):
        for i in range(4):
            q = self.q._replace(request=str(i))
            out = self.p.decide(i,q,q,live=True)
            self.assertEqual(out.lab,ALL)
            entry = (Completion(q,'s',200,False),Witness(q,'s',i,'auth',i==3))
            self.assertTrue(self.p.finish(i,(entry,),complete=True))
        q = Query('4','s',1,'GET')
        out = self.p.decide(4,q,q,live=True)
        self.assertEqual(out,Answer(ALL,8,ALL,'purpose_unverified'))

    def test_complete_ordered_group(self):
        q = self.q._replace(request='another')
        for x in (self.q,q):
            self.assertEqual(self.p.decide(1,x,x,live=True).reason,'first')
        flipped = ((self.item._replace(query=q),None),(self.item,self.w))
        self.assertFalse(self.p.finish(1,flipped,complete=True))
        self.assertEqual(self.p.decide(2,q,q,live=True),Answer())

    def test_live_and_binding(self):
        q = self.q
        self.assertEqual(self.p.decide(1,q,q,live=False),Answer())
        self.assertEqual(self.p.decide(1,q,q._replace(before='other'),live=True),Answer())
        self.assertEqual(self.p.decide(1,q,q,live=True).reason,'first')
        self.assertEqual(self.p.decide(1,q,q,live=True),Answer())
        self.assertFalse(self.p.finish(1,((self.item,self.w),),complete=False))

    def test_future_or_other(self):
        for evidence in (None,self.w._replace(received=2),self.w._replace(after='other'),
                         self.w._replace(query=self.q._replace(resource=3))):
            a,b = combine(self.item,evidence,1)
            self.assertFalse(a.observed)
            self.assertIsNone(b.witness)
        a,b = combine(self.item,self.w,1)
        self.assertTrue(a.observed)
        self.assertEqual((a.status,b.witness,b.success),(500,'auth',False))

    def test_contradiction(self):
        result,witness = combine(self.item._replace(observed=True),self.w,1)
        self.assertFalse(result.observed)
        self.assertIsNone(witness.witness)
