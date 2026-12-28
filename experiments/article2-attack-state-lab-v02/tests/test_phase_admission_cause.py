"""Tests for authenticated callbacks on closed numerical openings."""
import unittest

from phase_admission_cause import AdmissionCause, Decision, reason
from phase_request_arrival import Call, Result
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import CATALOG, COUNT, OPEN
from phase_request_two_lines import ALL, GAP, SCALE


def model():
    return CompletionModel(dict(phase=[[-1, 0, 0, 0, 0, SCALE, 0]],
                                owner=[[-1, SCALE, 0]], threshold=50,
                                cuts=[50]*6, lookup=[ALL]*COUNT))


class TestAdmissionCause(unittest.TestCase):
    def setUp(self):
        self.q = Call('a', 'session', 'POST', 0, OPEN)
        self.r = Result('a', 'session', 401, False)
        self.event = Decision(self.q, True, 12, 13)

    def rejected(self, batch):
        return reason(batch, self.q, 10, 14, self.r, False, True)

    def test_exact_cause(self):
        self.assertEqual(self.rejected((self.event,)), 'busy')
        self.assertEqual(self.rejected((self.event._replace(allowed=False),)), 'policy')
        r = Result('a', 'new', 200, False)
        self.assertEqual(reason((self.event,), self.q, 10, 14, r, True, True), 'success')
        self.assertIsNone(reason((self.event._replace(allowed=False),), self.q, 10, 14,
                                 r, True, True))

    def test_missing_duplicate_and_bad_chronology(self):
        e = self.event
        for batch in ((), (e, e), (object(),), [e], (e._replace(issued=10),),
                      (e._replace(issued=14),), (e._replace(received=14),),
                      (e._replace(allowed=1),), (e._replace(received=13.0),)):
            self.assertIsNone(self.rejected(batch))
        for delta, answer in ((GAP, 'busy'), (GAP+1, None)):
            self.assertEqual(reason((e,), self.q, 10, 10+delta, self.r, False, True), answer)

    def test_wrong_invocation(self):
        for opts in (dict(service=False), dict(before='other'), dict(token='b'),
                     dict(kind=CATALOG), dict(method='GET')):
            self.assertIsNone(self.rejected((self.event._replace(call=self.q._replace(**opts)),)))
        for opt in (dict(token='b'), dict(after='different'), dict(status=401.0),
                    dict(status=409), dict(joined=True)):
            self.assertIsNone(reason((self.event,), self.q, 10, 14,
                                     self.r._replace(**opt), False, True))
        for witness, verified in ((None, True), (False, False), (False, 1), (0, True)):
            self.assertIsNone(reason((self.event,), self.q, 10, 14, self.r, witness, verified))

    def test_uncertainty_survives_later_receipt(self):
        m = AdmissionCause(model(), {})
        first = m.forecast(10, self.q)
        self.assertEqual(first[1], ALL)
        m.close(self.r, False, access_source=True, closed=15)
        self.assertTrue(m.unknown)
        q = self.q._replace(token='b')
        self.assertEqual(m.forecast(20, q)[1], ALL)
        m.close(Result('b', 'new', 200, False), True, access_source=True,
                decisions=(Decision(q, True, 21, 22),), closed=23)
        self.assertEqual(m.cause, 'success')
        self.assertEqual(m.forecast(24, Call('r', 'new', 'GET', 0, CATALOG))[1], ALL)
        self.assertFalse(m.broken)

    def test_policy_retains_routine_but_does_not_assign_it(self):
        m = AdmissionCause(model(), {})
        first = m.forecast(10, self.q)
        m.close(self.r, False, access_source=True,
                decisions=(self.event._replace(allowed=False),), closed=14)
        self.assertEqual(m.cause, 'policy')
        self.assertEqual(first[1], ALL)
        answer, mask = m.forecast(20, self.q._replace(token='c'))
        self.assertEqual(mask, answer.possible | 1)
        self.assertFalse(m.broken)


if __name__ == '__main__':
    unittest.main()
