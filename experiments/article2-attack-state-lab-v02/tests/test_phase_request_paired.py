"""Exercise the holder's two-history inference without reference labels."""
import unittest

from phase_request_handler_history import CATALOG, OPEN
from phase_request_opening_scope import FAILED
from phase_request_paired import PairedHistory, Retained, close_group
from phase_request_task_intake import UNKNOWN
from phase_request_worker_history import Call, Result, Seen, GAP


class Constant:
    def infer(self, past, verb, service, kind):
        return (1, 1) if past else UNKNOWN


def opened():
    tracker, kept = PairedHistory(Constant()), Retained()
    # Retained evidence of an opening requires three preceding failures.
    for at in (4, 6, 8):
        kept.close(at, ((1, 'POST', 1, FAILED),))
    calls = (Call('first', 'x', 'GET', 1, CATALOG), Call('second', 'y', 'POST', 1, OPEN))
    answers = tracker.estimate(kept, 10, calls, (), (-1, -1), None, None)
    assert answers == (UNKNOWN, UNKNOWN)
    outcomes = (Result('first', 'a', 200, False), Result('second', 'b', 200, True))
    assert close_group(tracker, kept, 10, calls, outcomes, (None, True)) == [0, 1]
    return tracker, kept


class PairedTests(unittest.TestCase):
    def predict(self, lane, *, receipts=2, at=20, service=1):
        tracker, kept = opened()
        proof = (Seen('first', 'a', 11), Seen('second', 'b', 12))[:receipts]
        call = Call('third', 'a', 'GET', service, CATALOG)
        return tracker.estimate(kept, at, (call,), proof, (lane,), None, None)[0]

    def test_apply_each_refinement_before_union(self):
        self.assertEqual(self.predict(0), (1, 1))
        self.assertEqual(self.predict(1), (9, 1))
        self.assertEqual(self.predict(-1), (9, 1))
        self.assertEqual(self.predict(-1, service=2), (1, 1))

    def test_mismatch_requires_two_confirmed_fresh_histories(self):
        self.assertEqual(self.predict(1, receipts=1), UNKNOWN)
        self.assertEqual(self.predict(1, at=10+GAP), (9, 1))
        self.assertEqual(self.predict(1, at=11+GAP), UNKNOWN)
        self.assertEqual(self.predict(-1, receipts=0), UNKNOWN)

    def test_two_successive_rotations_resolve_after_forecasts(self):
        tracker, kept = PairedHistory(Constant()), Retained()
        calls = (Call('a', 'x', 'POST', 1, OPEN), Call('b', 'y', 'POST', 1, OPEN))
        answers = tracker.estimate(kept, 10, calls, (), (-1, -1), None, None)
        self.assertEqual(answers, (UNKNOWN, UNKNOWN))
        results = (Result('a', 'y', 200, False), Result('b', 'z', 200, True))
        self.assertEqual(close_group(tracker, kept, 10, calls, results, (True, True)), [0, 0])
        self.assertEqual(set(tracker.live), {'z'})
        self.assertEqual(answers, (UNKNOWN, UNKNOWN))
