from unittest import TestCase
from unittest.mock import patch

from phase_request_dispatch import Dispatch, Submission, Observation
from phase_request_history import Query, Completion, ALL, LIMIT

MODEL = ([{} for _ in range(6)], 600000)


class Delivery(TestCase):
    def setUp(self):
        self.d = Dispatch(MODEL, {})
        self.q = Query('request','chain',1,'GET')
        self.v = self.d.register(1,((self.q,2),))
        self.handle = Submission(self.d.token(self.v,self.q.request),self.q,2,5)

    def test_consumed_once(self):
        with patch('phase_request_dispatch.perf_counter_ns',return_value=8):
            self.assertEqual(self.d.observe(self.v,self.handle,submitted=True),Observation(ALL,8,8,8))
            self.assertIsNone(self.d.token(self.v,self.q.request))
            self.assertEqual(self.d.observe(self.v,self.handle,submitted=True),Observation())
        self.assertIsNone(self.d.register(2,((self.q,2),)))

    def test_wrong_service_is_not_an_observation(self):
        x = self.handle._replace(service=True)
        self.assertEqual(self.d.observe(self.v,x,submitted=True),Observation())
        self.assertIsNone(self.d.token(self.v,'request'))

    def test_reused_key_does_not_transfer_an_attempt(self):
        other = Dispatch(MODEL, {})
        v = other.register(1,((self.q,2),))
        self.assertEqual(other.observe(v,self.handle,submitted=True),Observation())
        self.assertIsNone(other.token(v,'request'))

    def test_changed_request_retires_group(self):
        ticket = self.handle._replace(query=self.q._replace(resource=2))
        self.assertEqual(self.d.observe(self.v,ticket,submitted=True),Observation())
        self.assertFalse(self.d.finish(self.v,(Completion(self.q,'chain',200),),complete=True))

    def test_missing_submission(self):
        self.assertEqual(self.d.observe(self.v,self.handle,submitted=False),Observation())
        self.assertIsNone(self.d.token(self.v,'request'))

    def test_expiry_keeps_timing_but_retracts_singleton(self):
        with patch('phase_request_dispatch.perf_counter_ns',side_effect=[5,6,7,5+LIMIT]), \
             patch.object(self.d._source,'take',return_value=4):
            answer = self.d.observe(self.v,self.handle,submitted=True)
            self.assertEqual(answer,Observation(ALL,6,7,5+LIMIT))
            self.assertFalse(self.d._active)

    def test_different_group_cannot_consume(self):
        with patch('phase_request_dispatch.perf_counter_ns',return_value=8):
            self.d.observe(self.v,self.handle,submitted=True)
            self.assertTrue(self.d.finish(self.v,(Completion(self.q,'chain',200),),complete=True))
        self.assertFalse(self.d._active)
        q = self.q._replace(request='another')
        v = self.d.register(2,((q,2),))
        self.assertIsNotNone(v)
        self.assertIsNone(self.d.token(self.v,'another'))
        now = Submission(self.d.token(v,'another'),q,2,5)
        self.assertEqual(self.d.observe(self.v,now,submitted=True),Observation())

    def test_no_choice_from_an_incomplete_group(self):
        self.assertFalse(self.d.finish(self.v,(),complete=True))
        self.assertEqual(self.d.observe(self.v,self.handle,submitted=True),Observation())
