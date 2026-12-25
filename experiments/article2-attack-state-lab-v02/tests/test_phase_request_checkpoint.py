import unittest
from unittest.mock import patch
from phase_request_checkpoint import Active, Checkpoint, Query, ALL, LIMIT


class Checks(unittest.TestCase):
    def setUp(self):
        mocked = patch('phase_request_checkpoint.perf_counter_ns',return_value=28)
        self.clock = mocked.start()
        self.addCleanup(mocked.stop)
        self.q = Query('request','owner',1,'GET')
        self.key = object()
        self.current = Active(self.key,Query(*self.q),2,22,True)

    def make(self,mask=32):
        return Checkpoint(self.key,self.q,2,18,mask)

    def test_exact(self):
        for m in range(1,64):
            gate = self.make(m)
            self.assertEqual(gate.take(lambda:self.current),m)
            self.assertEqual(gate.take(lambda:self.current),ALL)

    def test_mismatch_and_invalid_life(self):
        for field,values in dict(attempt=(object(),None),service=(False,2.,5),
                                  running=(1,None,False),entered=(True,1,29),
                                  query=(tuple(self.q),self.q._replace(resource=True),
                                         self.q._replace(request='another'),
                                         self.q._replace(before='other'))).items():
            for value in values:
                gate = self.make()
                self.assertEqual(gate.take(lambda:self.current._replace(**{field:value})),ALL)
                self.assertEqual(gate.take(lambda:self.current),ALL)

    def test_freshness(self):
        for t,expected in [(27,ALL),(28,32),(LIMIT+17,32),(LIMIT+18,ALL)]:
            self.clock.return_value = 28
            gate = self.make()
            self.clock.return_value = t
            self.assertEqual(gate.take(lambda:self.current),expected)

    def test_spent_before_read(self):
        gate = self.make()
        def peek():
            self.assertEqual(gate.take(lambda:self.current),ALL)
            return self.current
        self.assertEqual(gate.take(peek),32)

    def test_failed_snapshot(self):
        for fn in (None, lambda:1/0, lambda:None, lambda:tuple(self.current)):
            gate = self.make()
            self.assertEqual(gate.take(fn),ALL)
            self.assertEqual(gate.take(lambda:self.current),ALL)

    def test_forbidden_values(self):
        for m in (None,0,False,True,-1,64,5.):
            self.assertEqual(self.make(m).take(lambda:self.current),ALL)
        for key in (None,True,42,'key'):
            self.assertEqual(Checkpoint(key,self.q,2,18,8).take(
                lambda:self.current._replace(attempt=key)),ALL)

    def test_early_then_live(self):
        gate = self.make()
        self.clock.return_value=40
        self.assertEqual(gate.take(lambda:self.current._replace(entered=38)),32)

    def test_expired_on_issue(self):
        self.clock.return_value = 18+LIMIT
        gate = self.make()
        self.clock.return_value = 30
        self.assertEqual(gate.take(lambda:self.current),ALL)
