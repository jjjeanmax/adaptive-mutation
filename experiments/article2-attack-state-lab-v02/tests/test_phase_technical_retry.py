"""Passive numerical retry windows and separation of feature and event logs."""
import unittest

from phase_admission_cause import Decision
from phase_request_arrival import Call, Result, Seen
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import CATALOG, COUNT, OPEN
from phase_request_two_lines import ALL, GAP, SCALE
from phase_technical_retry import Retry, TechnicalRetry


class RetryTests(unittest.TestCase):
    def setUp(self):
        tree = dict(phase=[[-1, 0, SCALE, 0, 0, 0, 0]], owner=[[-1, SCALE, 0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        self.model = CompletionModel(tree)
        self.q = Call('one', 'pending', 'POST', 0, OPEN)
        self.second = self.q._replace(token='two')
        self.receipts = (Seen('one', 'pending', 15),)

    def opened(self, *, ablation=False, allow=True):
        m = TechnicalRetry(self.model, {}, ablation=ablation)
        self.assertEqual(m.forecast(10, self.q)[1], ALL)
        self.assertFalse(m.support)
        batch = () if allow is None else (Decision(self.q, allow, 12, 14),)
        m.close(Result('one', 'pending', 401, False), False, access_source=True,
                decisions=batch, closed=15)
        self.assertFalse(m.broken)
        return m

    def test_strict_scope_and_clock(self):
        retry = Retry(self.q, 10, 15)
        self.assertTrue(retry.matches(self.second, GAP+10))
        for at in (0, 15, GAP+11, 20.0, False):
            self.assertFalse(retry.matches(self.second, at))
        for change in (dict(before='other'), dict(token='one'), dict(method='GET'),
                       dict(service=1), dict(service=False), dict(kind=CATALOG)):
            self.assertFalse(retry.matches(self.second._replace(**change), 20))

    def test_preserve_old_mask_even_when_nonroutine(self):
        m = self.opened()
        pair, keep = m.forecast(20, self.second, self.receipts)
        self.assertTrue(m.support)
        self.assertEqual(pair.possible, 2)
        self.assertEqual(m.prior_mask, 2)
        self.assertEqual(keep, 3)

    def test_policy_or_missing_cannot_trigger_retry(self):
        for allowed in (False, None):
            m = self.opened(allow=allowed)
            _, keep = m.forecast(20, self.second, self.receipts)
            self.assertEqual(keep, m.prior_mask)
            self.assertFalse(m.support)
            self.assertEqual(keep, ALL if allowed is None else 3)

    def test_stale_different_service_or_read(self):
        for at, q in ((GAP+11, self.second), (20, self.second._replace(service=1)),
                      (20, self.second._replace(method='GET', kind=CATALOG)),
                      (20, self.second._replace(before='other'))):
            m = self.opened()
            _, keep = m.forecast(at, q, self.receipts)
            self.assertFalse(m.support)
            self.assertEqual(keep, m.prior_mask)

    def test_ablation_preserves_actual_history(self):
        m = self.opened(ablation=True)
        m.forecast(20, self.second, self.receipts)
        self.assertEqual(m.removed, 1)
        for state in m._states:
            self.assertEqual(state.tracker.past[0], ((1, 2, OPEN),))
            self.assertEqual(state.tracker.live['pending'][1], 'one')
            self.assertEqual(state.tracker.suffix, ())

    def test_previous_policy_blocks_ablation_even_after_new_busy(self):
        m = self.opened(ablation=True, allow=False)
        m.forecast(20, self.second, self.receipts)
        m.close(Result('two', 'pending', 401, False), False, access_source=True,
                decisions=(Decision(self.second, True, 21, 22),), closed=23)
        _, mask = m.forecast(30, self.q._replace(token='three'))
        self.assertTrue(m.policy_seen)
        self.assertEqual(mask, 3)
        self.assertEqual(m.removed, 0)

    def test_one_operation_scope(self):
        m = self.opened()
        m.forecast(20, self.second, self.receipts)
        m.close(Result('two', 'ok', 200, False), True, access_source=True,
                decisions=(Decision(self.second, True, 21, 22),), closed=23)
        _, mask = m.forecast(30, self.q._replace(token='three', before='ok'),
                             (Seen('two', 'ok', 25),))
        self.assertFalse(m.support)
        self.assertEqual(mask, m.prior_mask)

    def test_type_and_duplicate_token(self):
        with self.assertRaises(ValueError):
            TechnicalRetry(self.model, {}, ablation=1)
        m = self.opened()
        self.assertEqual(m.forecast(20, self.q, self.receipts)[1], ALL)
        self.assertFalse(m.support)
        self.assertTrue(m.broken)


if __name__ == '__main__':
    unittest.main()
