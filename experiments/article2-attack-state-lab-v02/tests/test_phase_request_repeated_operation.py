"""Independent repeated-cycle contracts."""
import unittest
from phase_request_arrival import Call, Result, Seen
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import OPEN, COUNT, CATALOG
from phase_request_opening_scope import Change
from phase_request_operation_history import OperationHistory, NONE, FIRST, WAITED, UNRESOLVED
from phase_request_outcome_history import Note
from phase_request_repeated_operation import RepeatedOperation
from phase_request_two_lines import ALL, SCALE, GAP


def attempt(cls=RepeatedOperation, *, step=10, prior=200, begin=True, site=0,
            waits=(), receipt=True, status=200, other=False, extra=None, **kw):
    tree = CompletionModel(dict(phase=[[-1, SCALE, 0, 0, 0, 0, 0]],
                           owner=[[-1, SCALE, 0]], threshold=50,
                           cuts=[50]*6, lookup=[ALL]*COUNT))
    o = cls(tree, {})
    o.chain(0, Call('o', 'a', 'POST', 0, OPEN))
    o.close(Result('o', 'b', 200, False), True)
    if begin:
        o.chain(5, Call('r', 'b', 'GET', 0, CATALOG), (Seen('o', 'b', 1),))
        o.close(Result('r', 'b', prior, False))
    if other:
        o.chain(6, Call('s', 'd', 'GET', 0, CATALOG))
        o.close(Result('s', 'd', 200, False))
    for j, (code, bit, checked) in enumerate(waits):
        token = 'w' + str(j)
        o.chain(6+j, Call(token, 'b', 'POST', 0, OPEN))
        o.close(Result(token, 'b', code, False), bit, access_source=checked)
    o.chain(step, Call('v', 'b', 'POST', site, OPEN),
            () if begin else (Seen('o', 'b', 1),), **kw)
    o.close(Result('v', 'c', status, False), True)
    v = o.chain(step+3, Call('y', 'c', 'GET', site, CATALOG),
                (Seen('v', 'c', step+1),) if receipt else (), **(extra or {}))
    return o, v


class TestRepeatedOperation(unittest.TestCase):
    def test_restart_is_not_a_ledger_reset(self):
        for other in (False, True):
            prev, a = attempt(OperationHistory, other=other)
            curr, b = attempt(other=other)
            self.assertEqual((a.evidence, b.evidence), (NONE, FIRST))
            self.assertEqual(prev.tracker.past, curr.tracker.past)
            self.assertEqual(len(curr.tracker.past[0]), 3)
            self.assertEqual(a.baseline, b.baseline)

    def test_same_task_and_receipts(self):
        for kw in [dict(receipt=False), dict(site=1), dict(begin=False),
                   dict(prior=None), dict(status=None), dict(notice=(6, 8)),
                   dict(change=Change(0, 5, 6)), dict(extra=dict(change=Change(0, 10, 11))),
                   dict(notes=(Note('r', 'b', 'b', 6, 7, False),))]:
            self.assertEqual(attempt(**kw)[1].evidence, NONE, kw)

    def test_age(self):
        for step, expected in [(5, NONE), (5+GAP, FIRST), (6+GAP, NONE)]:
            self.assertEqual(attempt(step=step)[1].evidence, expected)

    def test_cause_is_observed_not_imputed(self):
        for waiting, flag in [((409, None, False), WAITED), ((None, None, False), UNRESOLVED),
                              ((401, False, False), UNRESOLVED), ((401, False, True), NONE)]:
            self.assertEqual(attempt(waits=[waiting])[1].evidence, flag)

    def test_failed_or_double_wait(self):
        waits = [(409, None, False), (None, None, False)]
        self.assertEqual(attempt(waits=waits)[1].evidence, UNRESOLVED)
        self.assertEqual(attempt(waits=waits, notes=(Note('w0', 'b', 'b', 6, 7, True),))[1].evidence,
                         NONE)


if __name__ == '__main__':
    unittest.main()
