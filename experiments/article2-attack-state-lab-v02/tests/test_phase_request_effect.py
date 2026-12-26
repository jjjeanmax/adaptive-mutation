import unittest

from phase_request_effect import Effect, Witness, Continuation, Outcome
from phase_request_history import LIMIT
from phase_request_once import Work


class EffectTests(unittest.TestCase):
    def setUp(self):
        self.a = Work('s','t',1,'a',1,2)
        self.b = Work('s','t',1,'b',2,3)
        self.one = Effect(self.a,'live',True,7,0)
        self.proof = Witness(self.one,15,20)

    def fresh(self):
        return Continuation(self.a,'live',10,7,verified=True)

    def test_scoped_extension(self):
        for state,slots in [(self.one,2),(self.one._replace(left=0,right=7),1),
                            (self.one._replace(once=False),3)]:
            for mask in range(1,64):
                gate = self.fresh()
                w = self.proof._replace(effect=state)
                self.assertEqual(gate.preview(w,21,trusted=True),Outcome(slots,63,True))
                out = gate.consume(w,22,self.b,state,mask,trusted=True,locked=True)
                self.assertEqual((out.slots,out.committed_first),(slots,True))
                self.assertEqual(out.phases,mask|1 if mask&16 else mask)
                self.assertEqual(gate.consume(w,23,self.b,state,mask,trusted=True,locked=True),Outcome())
                self.assertEqual(gate.preview(w,24,trusted=True),Outcome())

    def test_delayed_or_invalid_evidence(self):
        for w in (None,self.proof._replace(observed=9),self.proof._replace(observed=21),
                  self.proof._replace(received=True),self.proof._replace(received=30)):
            self.assertEqual(self.fresh().preview(w,30,trusted=True),Outcome())
        for at in (0,True,20,10+LIMIT,10+LIMIT+1):
            self.assertEqual(self.fresh().preview(self.proof,at,trusted=True),Outcome())
        self.assertEqual(self.fresh().preview(self.proof,25),Outcome())

    def test_mismatch_and_changed_authority(self):
        for state in [self.one._replace(**kw) for kw in
                      (dict(source=self.a._replace(task='other')),dict(once=False),dict(once=1),
                       dict(attempt='old'),dict(left=8),dict(left=0),dict(right=7),dict(right=False))]:
            self.assertEqual(self.fresh().consume(self.proof,25,self.b,state,16,
                                                  trusted=True,locked=True),Outcome())
        for w in (None,self.a,self.b._replace(version=2),self.b._replace(task='other')):
            self.assertEqual(self.fresh().consume(self.proof,25,w,self.one,16,
                                                  trusted=True,locked=True),Outcome())
        self.assertEqual(self.fresh().consume(self.proof,25,self.b,self.one,16,trusted=True),
                         Outcome())

    def test_unverified_origin(self):
        for gate in (Continuation(self.a,'live',10,7),Continuation(self.a,'live',10,True,verified=True)):
            self.assertEqual(gate.preview(self.proof,30,trusted=True),Outcome())
