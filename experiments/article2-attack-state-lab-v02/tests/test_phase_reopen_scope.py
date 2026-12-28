"""Passive safety checks for 285R. No archive or external services required."""
import unittest

from phase_reopen_scope import ReopenScope, _Repetition, unresolved
from phase_request_arrival import Call, Result, Seen
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import CATALOG, COUNT, OPEN
from phase_request_outcome_history import Note
from phase_request_source_alternatives import SourceAlternatives
from phase_request_two_lines import ALL, GAP, SCALE


class ReopenTests(unittest.TestCase):
    def setUp(self):
        self.open = Call('one', 'a', 'POST', 0, OPEN)
        self.read = Call('two', 'b', 'GET', 0, CATALOG)
        self.repeat = Call('three', 'b', 'POST', 0, OPEN)
        self.next = Call('four', 'c', 'GET', 0, CATALOG)
        self.opened = Result('one', 'b', 200, False)
        self.data = Result('two', 'b', 200, False)
        self.reopened = Result('three', 'c', 200, False)
        self.missing = Result('three', 'b', None, False)

    def history(self, *, first=None, read=None, checked=True):
        state = _Repetition()
        self.assertFalse(state.begin(10, self.open, (), (), None, None))
        state.close(first or self.opened, True, checked)
        self.assertFalse(state.begin(20, self.read, (), (), None, None))
        state.close(read or self.data, None, False)
        return state

    def test_explicit_scope_for_unknown_reason(self):
        self.assertTrue(unresolved(self.repeat, self.missing, False, True))
        for kw in [dict(status=401), dict(status=409), dict(token='other'),
                   dict(after='new'), dict(joined=True)]:
            self.assertFalse(unresolved(self.repeat, self.missing._replace(**kw), False, True))
        for q in (self.repeat._replace(kind=0), self.repeat._replace(method='GET')):
            self.assertFalse(unresolved(q, self.missing, False, True))
        for bit, scope in [(False, False), (True, True), (None, True), (0, True)]:
            self.assertFalse(unresolved(self.repeat, self.missing, bit, scope))

    def test_two_confirmed_opens_without_client_record(self):
        state = self.history()
        self.assertTrue(state.begin(30, self.repeat, (), (), None, None))
        state.close(self.reopened, True, True)
        self.assertTrue(state.begin(40, self.next, (), (), None, None))

    def test_waiting_keeps_only_the_reopening_option(self):
        for status, bit in [(401, False), (409, None), (None, False)]:
            state = self.history()
            self.assertTrue(state.begin(30, self.repeat, (), (), None, None))
            state.close(self.missing._replace(status=status), bit, bit is False)
            self.assertTrue(state.begin(40, self.repeat._replace(token='four'), (), (), None, None))
            state.close(Result('four', 'b', status, False), bit, bit is False)
            self.assertFalse(state.begin(50, self.read._replace(token='five'), (), (), None, None))

    def test_known_prior_success_and_binding_required(self):
        for state in [self.history(checked=False), self.history(first=self.opened._replace(joined=True)),
                      self.history(read=self.data._replace(status=401)),
                      self.history(read=self.data._replace(after='other')),
                      self.history(read=self.data._replace(status=None))]:
            self.assertFalse(state.begin(30, self.repeat, (), (), None, None))
        for q in (self.repeat._replace(kind=0), self.repeat._replace(before='other'),
                  self.repeat._replace(service=1)):
            self.assertFalse(self.history().begin(30, q, (), (), None, None))

    def test_time_and_change_constraints(self):
        for at, notice, change in [(20, None, None), (19, None, None), (GAP+21, None, None),
                                   (30, (15, 16), None), (30, None, object())]:
            self.assertFalse(self.history().begin(at, self.repeat, (), (), notice, change))
        self.assertTrue(self.history().begin(GAP+20, self.repeat, (), (), None, None))

    def test_delayed_conflict_and_reused_projection(self):
        ok = Seen('two', 'b', 21)
        n = Note('two', 'b', 'b', 21, 22, True)
        for rows, notes in [((ok, ok), ()), ((ok,), (n._replace(ok=False),)),
                            ((), (n._replace(received=30),)), ((ok._replace(after='x'),), (n,)),
                            ((ok,), (n._replace(returned=22),))]:
            self.assertFalse(self.history().begin(30, self.repeat, rows, notes, None, None))
        state = self.history()
        self.assertTrue(state.begin(30, self.repeat, (), (), None, None))
        state.close(self.reopened, True, True)
        self.assertFalse(state.begin(40, self.next, (), (n._replace(ok=False),), None, None))

    def model(self):
        tree = dict(phase=[[-1, 0, 0, 0, 0, SCALE, 0]], owner=[[-1, SCALE, 0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        return CompletionModel(tree)

    def test_full_adapter_keeps_old_mask_and_original_receipts(self):
        model = self.model()
        old, new = SourceAlternatives(model, {}), ReopenScope(model, {})
        for at, call, result, witness in [(10, self.open, self.opened, True),
                                          (20, self.read, self.data, None),
                                          (30, self.repeat, self.reopened, True),
                                          (40, self.next, Result('four', 'c', 200, False), None)]:
            reference = old.estimate(at, call)
            pred = new.estimate(at, call)
            self.assertEqual((pred.direct, pred.original), (reference.direct, reference.possible))
            self.assertEqual(pred.possible | pred.original, pred.possible)
            self.assertEqual(new.original._states[0].tracker.live, old._states[0].tracker.live)
            for x in (old, new):
                x.close(result, witness, access_source=witness is not None)
                self.assertFalse(x.broken)

    def test_bad_order_stops_without_a_confident_prediction(self):
        ob = ReopenScope(self.model(), {})
        ob.close(self.opened, True)
        self.assertTrue(ob.broken)
        self.assertEqual(tuple(ob.estimate(10, self.open)), (ALL,)*4)


if __name__ == '__main__':
    unittest.main()
