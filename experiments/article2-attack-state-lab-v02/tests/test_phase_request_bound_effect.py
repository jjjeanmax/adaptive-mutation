import unittest

from phase_request_bound_effect import BoundContinuation
from phase_request_effect import Effect, Witness, Outcome
from phase_request_once import Work


class BoundTests(unittest.TestCase):
    def setUp(self):
        self.a = Work('s','t',1,'r15',0,15)
        self.b = Work('s','t',1,'metric',0,16)
        self.state = Effect(self.a,'live',True,46,0)
        self.proof = Witness(self.state,2,3)

    def fresh(self, expected=None, preview=True):
        gate = BoundContinuation(self.a,expected or self.b,'live',1,46,verified=True)
        if preview:
            gate.preview(self.proof,4,trusted=True)
        return gate

    def send(self, gate, w=None, proof=None, issued=5):
        return gate.consume(proof or self.proof,issued,6,7,w or self.b,self.state,16,
                            locked=True,trusted=True)

    def test_exact_operation(self):
        for edit in (dict(session='else'),dict(task='neighbor'),dict(version=2),
                     dict(request='x'),dict(service=1),dict(resource=98),dict(version=True)):
            gate = self.fresh()
            self.assertEqual(self.send(gate,self.b._replace(**edit)),Outcome())
            self.assertEqual(self.send(gate),Outcome())
        self.assertEqual(self.send(self.fresh()),Outcome(2,17,True))

    def test_replay_and_preview(self):
        gate = self.fresh()
        self.assertEqual(gate.preview(self.proof,4,trusted=True),Outcome())
        self.assertEqual(self.send(gate),Outcome())
        self.assertEqual(self.send(self.fresh(preview=False)),Outcome())
        self.assertEqual(self.send(self.fresh(self.a)),Outcome())
        self.assertEqual(self.send(self.fresh(),proof=self.proof._replace(received=4)),Outcome())
        for stamp in (3,6,7,True):
            self.assertEqual(self.send(self.fresh(),issued=stamp),Outcome())

    def test_cannot_attach_late(self):
        gate = self.fresh(preview=False)
        self.assertEqual(gate.preview(self.proof,3,trusted=True),Outcome())
        self.assertEqual(self.send(gate),Outcome())
        self.assertEqual(gate.preview(self.proof,5,trusted=True),Outcome())
