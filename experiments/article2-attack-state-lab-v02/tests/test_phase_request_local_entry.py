from unittest import TestCase
from unittest.mock import patch

from phase_request_history import ALL, LIMIT
from phase_request_local_entry import Invocation, Offer, LocalEntry


class AtFirstUse(TestCase):
    def setUp(self):
        self.x = Invocation(2,3,4)
        self.offer = Offer(self.x,5,6,8)
        self.gate = LocalEntry()

    def test_once_on_entry(self):
        self.assertTrue(self.gate.arm(self.x,self.offer,7))
        with patch('phase_request_local_entry.perf_counter_ns',return_value=9):
            self.assertEqual(self.gate.take(self.x,8,live=True),8)
            self.assertEqual(self.gate.take(self.x,8,live=True),ALL)
        self.assertFalse(self.gate.arm(self.x,self.offer,7))

    def test_not_armed_or_cancelled(self):
        self.assertEqual(self.gate.take(self.x,8,live=True),ALL)
        self.assertTrue(self.gate.arm(self.x,self.offer,7))
        self.gate.cancel()
        self.assertEqual(self.gate.take(self.x,8,live=True),ALL)

    def test_invalid_claims(self):
        for bad in [dict(binding=self.x._replace(call=5)),dict(binding=self.x._replace(generation=4)),
                    dict(binding=self.x._replace(attempt=3)),dict(mask=True),dict(mask=0),dict(mask=64),
                    dict(issued=8),dict(opened=-1),dict(opened=True)]:
            gate = LocalEntry()
            self.assertFalse(gate.arm(self.x,self.offer._replace(**bad),7))
            self.assertEqual(gate.take(self.x,8,live=True),ALL)

    def test_expiry_and_order(self):
        for t,stamp,live in ((6,9,True),(8,5+LIMIT,True),(9,8,True),(8,8,False)):
            gate = LocalEntry()
            self.assertTrue(gate.arm(self.x,self.offer,7))
            with patch('phase_request_local_entry.perf_counter_ns',return_value=stamp):
                self.assertEqual(gate.take(self.x,t,live=live),ALL)
        self.assertFalse(self.gate.arm(self.x,self.offer,5+LIMIT))

    def test_release_and_old_generation(self):
        self.assertTrue(self.gate.arm(self.x,self.offer,7))
        self.gate.cancel()
        old = Invocation(3,2,4)
        self.assertFalse(self.gate.arm(old,self.offer._replace(binding=old),7))

    def test_aborted_attempt_cannot_be_retried(self):
        self.assertTrue(self.gate.arm(self.x,self.offer,7))
        with patch('phase_request_local_entry.perf_counter_ns',return_value=9):
            self.assertEqual(self.gate.take(self.x._replace(call=8),8,live=True),ALL)
            self.assertEqual(self.gate.take(self.x,8,live=True),ALL)

    def test_conflicting_registrations(self):
        self.assertTrue(self.gate.arm(self.x,self.offer,7))
        y = Invocation(3,4,1)
        self.assertFalse(self.gate.arm(y,self.offer._replace(binding=y),7))
        self.assertEqual(self.gate.take(self.x,8,live=True),ALL)
