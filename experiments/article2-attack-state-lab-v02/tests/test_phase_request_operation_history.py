"""Passive prefix tests with no private input files."""
import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, OPEN
from phase_request_opening_scope import Change
from phase_request_operation_history import (OperationHistory, RecentEvents, NONE, FIRST,
                                             WAITED, UNRESOLVED, Prediction)
from phase_request_outcome_history import Note
from phase_request_two_lines import ALL, DEPTH, GAP


from phase_request_completion_set import CompletionModel


class Tree(CompletionModel):
    def __init__(self):
        self.views = []

    def infer(self, history, method, service, kind):
        self.views.append(history)
        # q0 only on an isolated successful registration.
        return (1, 1) if history == ((1, 1, OPEN),) else (8, 8)


def begin(cls=OperationHistory, retries=(), *, checked=False, status=200, witness=True,
          kind=OPEN, receipt=True, joined=False):
    o = cls(Tree(), {})
    for j, (code, bit) in enumerate(retries):
        name = 'w' + str(j)
        o.chain(j+1, Call(name, 'a', 'POST', 0, OPEN))
        o.close(Result(name, 'a', code, False), bit, access_source=checked)
    o.chain(10, Call('open', 'a', 'POST', 0, kind))
    o.close(Result('open', 'b', status, joined), witness)
    out = o.chain(20, Call('x', 'b', 'GET', 0, CATALOG),
                  (Seen('open', 'b', 11),) if receipt else ())
    return o, out


def next_read(o, t=30, token='y', method='GET', service=0, kind=CATALOG, **kw):
    return o.chain(t, Call(token, 'b', method, service, kind), **kw)


def following(code=200, **kw):
    o, _ = begin(**kw)
    o.close(Result('x', 'b', code, False))
    return next_read(o)


class TestOperation(unittest.TestCase):
    def test_no_current_result_and_same_ledger(self):
        for retries, flag in [((), FIRST), ([(409, None)]*3, WAITED)]:
            o, x = begin(retries=retries)
            self.assertEqual((x.evidence, x.grouped), (flag, 1))
            o.close(Result('x', 'b', 200, False))
            y = next_read(o)
            self.assertEqual((y.evidence, y.grouped), (flag, 1))
            self.assertEqual(y.supported, y.baseline | 1)
            self.assertEqual(len(o.tracker.past[0]), 2 + len(retries))

    def test_generic_failure_stays_unresolved(self):
        for v in [(None, None), (None, False), (401, False), (401, None)]:
            y = following(retries=[v, (409, None)])
            self.assertEqual((y.evidence, y.grouped), (UNRESOLVED, y.supported))
            self.assertEqual(y.supported, 9)

    def test_source_denial_and_wrong_kind(self):
        for kw in [dict(retries=[(401, False)], checked=True), dict(kind=0),
                   dict(retries=[(500, None)]), dict(retries=[(409, False)])]:
            self.assertEqual(following(**kw).evidence, NONE)

    def test_no_reconstruction_from_missing_fields(self):
        for kw in [dict(status=None), dict(witness=None), dict(receipt=False),
                   dict(joined=True), dict(code=None), dict(code=404)]:
            self.assertEqual(following(**kw).evidence, NONE)

    def test_full_depth(self):
        o, x = begin()
        for i in range(1, DEPTH+1):
            o.close(Result(o.pending.token, 'b', 200, False))
            v = next_read(o, t=20+i, token=str(i))
            self.assertEqual(v.evidence, FIRST if i < DEPTH else NONE)

    def test_boundary_and_ties(self):
        for t, flag in [(20, NONE), (GAP+20, FIRST), (GAP+21, NONE)]:
            o, _ = begin()
            o.close(Result('x', 'b', 200, False))
            self.assertEqual(next_read(o, t).evidence, flag)

    def test_contradiction_or_new_service(self):
        bad = Note('x', 'b', 'b', 22, 23, False)
        for kw in [dict(notes=(bad,)), dict(service=1), dict(kind=0),
                   dict(change=Change(0, 10, 11)), dict(notice=(12, 14))]:
            o, _ = begin()
            o.close(Result('x', 'b', 200, False))
            self.assertEqual(next_read(o, **kw).evidence, NONE)
            o.close(Result('y', 'b', 200, False))
            self.assertEqual(next_read(o, 40, 'z').evidence, NONE)

    def test_wait_conflict_before_and_after_opening(self):
        for early in (False, True):
            for code in (409, None):
                for ok in (True, False):
                    o = OperationHistory(Tree(), {})
                    note = Note('w', 'a', 'a', 2, 3, ok)
                    o.chain(1, Call('w', 'a', 'POST', 0, OPEN))
                    o.close(Result('w', 'a', code, False))
                    o.chain(10, Call('p', 'a', 'POST', 0, OPEN),
                            notes=(note,) if early else ())
                    o.close(Result('p', 'b', 200, False), True)
                    x = next_read(o, t=20, receipts=(Seen('p', 'b', 11),),
                                  notes=() if early else (note,))
                    flag = WAITED if code else UNRESOLVED
                    self.assertEqual(x.evidence, NONE if ok else flag)
                    if ok:
                        self.assertEqual(x.grouped, x.baseline)

    def test_parallel_stream(self):
        o, _ = begin()
        o.close(Result('x', 'b', 200, False))
        o.chain(20, Call('p', 'c', 'GET', 0, CATALOG))
        o.close(Result('p', 'c', 200, False))
        self.assertEqual(next_read(o, change=Change(1, 20, 22)).evidence, FIRST)

    def test_broken_always_answers(self):
        o, _ = begin()
        self.assertEqual(next_read(o), Prediction(ALL, ALL, ALL, NONE))
        self.assertTrue(o.broken)


class TestAges(unittest.TestCase):
    def test_age_is_inclusive_and_ledger_remains_complete(self):
        for t, n in [(10+GAP, 2), (11+GAP, 1), (20+GAP, 1), (21+GAP, 0)]:
            o, _ = begin(RecentEvents)
            o.close(Result('x', 'b', 200, False))
            next_read(o, t)
            m = o.tracker.model
            self.assertEqual(len(m.views[-1]), n)
            self.assertEqual(len(o.tracker.past[0]), 2)

    def test_only_catalog_is_changed(self):
        for kind in (0, 1):
            o, _ = begin(RecentEvents)
            o.close(Result('x', 'b', 200, False))
            next_read(o, GAP+11, kind=kind)
            self.assertEqual(len(o.tracker.model.views[-1]), 2)

    def test_tied_rotation_uses_filtered_copy(self):
        o = RecentEvents(Tree(), {})
        o.chain(0, Call('o', 'a', 'POST', 0, OPEN))
        o.close(Result('o', 'a', 401, False), False)
        o.chain(10, Call('p', 'a', 'POST', 0, OPEN))
        o.close(Result('p', 'a', 401, False), False)
        t = GAP+1
        o.chain(t, Call('z', 'a', 'POST', 0, OPEN))
        proof = o.close(Result('z', 'b', 200, False), True)
        next_read(o, t, proof=proof)
        self.assertEqual(len(o.tracker.model.views[-1]), 2)
        self.assertEqual(len(o._histories[0]), 3)

    def test_equal_tick_on_other_lane(self):
        o, _ = begin(RecentEvents)
        o.close(Result('x', 'b', 200, False))
        o.chain(11+GAP, Call('p', 'c', 'GET', 1, CATALOG))
        o.close(Result('p', 'c', 200, False))
        next_read(o, 11+GAP)
        self.assertEqual(o.tracker.model.views[-1], ((0, 1, CATALOG),))
        self.assertEqual(o.tracker.cuts, (1, 0))


if __name__ == '__main__':
    unittest.main()
