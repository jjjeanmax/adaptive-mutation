"""Decision equivalence and request ownership before conversion of a service key."""
import unittest
from unittest.mock import patch

from phase_request_early_history import EarlyHistory, NotifiedHistory
from phase_request_handler_history import CATALOG, FORWARD
from phase_request_prior_transfer import AMBIGUOUS, CROSS
from phase_request_relative_span import extend
from phase_request_source_choice import BranchHistory, SourceChoice, resolve
from phase_request_task_intake import Task, UNKNOWN
from phase_request_worker_history import Call, GAP, Result, Seen


PROOF = (Seen('first', 'a', 11), Seen('second', 'b', 12))
LEFT, RIGHT = (8, 1), (32, 16)


def query(token='ask', alias='a', method='GET'):
    return Call(token, alias, method, 1, CATALOG if method == 'GET' else FORWARD)


class CountingModel:
    def __init__(self, fixed=None):
        self.fixed = fixed
        self.visits = []

    def infer(self, past, method, service, kind):
        self.visits.append((past, method, service, kind))
        if self.fixed is not None:
            return self.fixed
        if not past:
            return UNKNOWN
        return LEFT if past[-1][1] == 1 else RIGHT


def seeded(cls=EarlyHistory, fixed=None):
    h = cls(CountingModel(fixed))
    group = query('first', 'x'), query('second', 'y')
    if cls is BranchHistory:
        h.evaluate(10, group, ())
    else:
        h.select(10, group, (), (0, 1))
    h.reconcile(group, (Result('first', 'a', 200, False), Result('second', 'b', 503, False)))
    h.model.visits.clear()
    return h


class EarlyHistoryTests(unittest.TestCase):
    def test_selected_branch_equals_late_choice_with_fewer_descents(self):
        for cls in (EarlyHistory, NotifiedHistory):
            for alias in ('a', 'b'):
                for proof in (0, 1, -1, True, 0.0, None, '0', 2):
                    with self.subTest(cls=cls, alias=alias, proof=proof):
                        group = (query(alias=alias),)
                        old = seeded(BranchHistory)
                        (slot, main, alt), = old.evaluate(20, group, PROOF)
                        self.assertEqual(len(old.model.visits), 2)
                        h = seeded(cls)
                        answer, = h.select(20, group, PROOF, (proof,))
                        self.assertEqual(answer, resolve(main, alt, slot, proof))
                        if type(proof) is int and proof in (0, 1):
                            self.assertEqual(h.model.visits, [old.model.visits[int(proof != slot)]])
                        else:
                            self.assertEqual(h.model.visits, old.model.visits)

    def test_source_marker_must_be_consumed_before_selection(self):
        origin = SourceChoice((Task('run', 'one', 1), Task('run', 'two', 1)), (1, 0))
        job = object()
        token = origin.callers[0].issue(job)
        shown = (query(alias='b'),)
        self.assertEqual(seeded().select(20, shown, PROOF, (origin.read(job, token),)), (LEFT,))
        replay = origin.read(job, token)
        self.assertEqual(seeded().select(20, shown, PROOF, (replay,)), ((40, 17),))

    def test_unconfirmed_or_stale_neighbor_cannot_supply_a_different_slot(self):
        for at, seen, want in ((10 + GAP, PROOF, RIGHT),
                               (11 + GAP, PROOF, UNKNOWN),
                               (20, PROOF[:1], UNKNOWN)):
            h = seeded()
            self.assertEqual(h.select(at, (query(),), seen, (1,)), (want,))
            self.assertEqual(len(h.model.visits), int(want != UNKNOWN))
        h = seeded()
        self.assertEqual(h.select(20, (query(),), PROOF, (0,)), (LEFT,))
        h.reconcile((query(),), (Result('ask', 'a', 200, False),))
        # Only the other lane has expired. A missing marker cannot revive it.
        self.assertEqual(h.select(11 + GAP, (query('next'),), (), (-1,)), (LEFT,))

    def test_simultaneous_group_preserves_order_and_refuses_crossed_slots(self):
        group = query('one', 'b'), query('two')
        old = seeded(BranchHistory).evaluate(20, group, PROOF)
        self.assertTrue(all(alt is None for _, _, alt in old))
        for verified in ((1, 0), (-1, -1)):
            self.assertEqual(seeded().select(20, group, PROOF, verified),
                             tuple(main for _, main, _ in old))
        h = seeded()
        self.assertEqual(h.select(20, group, PROOF, (0, 0)), (UNKNOWN, LEFT))
        self.assertEqual(len(h.model.visits), 1)
        for malformed in (None, [1, 0], (1,), (1, 0, 0)):
            h = seeded()
            self.assertEqual(h.select(20, group, PROOF, malformed), (UNKNOWN, UNKNOWN))
            self.assertFalse(h.model.visits)

    def test_marker_never_confirms_an_unseen_service_key(self):
        for receipts in ((), (Seen('other', 'a', 18),), (Seen('first', 'a', 9),)):
            h = seeded()
            self.assertEqual(h.select(20, (query(),), receipts, (0,)), (UNKNOWN,))
            self.assertFalse(h.model.visits)
        for stamp in (20, 21, True, -1):
            h = seeded()
            with self.assertRaises(ValueError):
                h.select(20, (query(),), (Seen('first', 'a', stamp),), (0,))
            self.assertTrue(h.broken)

    def test_trusted_closure_repairs_history_and_rotation_requires_new_receipt(self):
        for cls in (EarlyHistory, NotifiedHistory):
            h = seeded(cls)
            self.assertEqual(h.select(20, (query(alias='b'),), PROOF, (0,)), (LEFT,))
            h.reconcile((query(),), (Result('ask', 'fresh', 503, False),))
            self.assertEqual(tuple(map(len, h.past)), (2, 1))
            group = (query('next', 'fresh'),)
            self.assertEqual(h.select(30, group, PROOF, (0,)), (UNKNOWN,))
            h.reconcile(group, (Result('next', 'fresh', 503, False),))
            seen = (Seen('ask', 'fresh', 21),)
            self.assertEqual(h.select(40, (query('last', 'fresh'),), seen, (0,)), (RIGHT,))

    def test_transfer_flag_follows_selected_history(self):
        h = seeded(NotifiedHistory, (AMBIGUOUS, 63))
        actual = (query('go', 'a', 'POST'),)
        h.select(20, actual, PROOF, (0,))
        h.reconcile(actual, (Result('go', 'a', 200, True),))
        shown = (query('next', 'b', 'POST'),)
        self.assertEqual(h.select(30, shown, (), (0,), notice=(22, 29)), ((CROSS, 63),))


def primed():
    h = seeded(NotifiedHistory, (2, 8))
    for at in (20, 30, 40, 50, 60, 70, 80):
        method = 'GET' if at < 50 else 'POST'
        calls = tuple(query(k + str(at), k, method) for k in 'ab')
        h.select(at, calls, PROOF if at == 20 else (), (0, 1))
        h.reconcile(calls, tuple(Result(q.token, q.before, 200, False) for q in calls))
    return h


class NotifiedHistoryTests(unittest.TestCase):
    def test_notice_suppresses_scale_on_claimed_and_alternative_paths(self):
        for slot in (0, 1, -1):
            group = (query('now', 'a', 'POST'),)
            h = primed()
            self.assertEqual(h.select(90, group, (), (slot,)), ((7, 8),))
            h = primed()
            past = tuple(h.past)
            self.assertEqual(h.select(90, group, (), (slot,), notice=(89, 89)), ((2, 8),))
            self.assertEqual(tuple(h.past), past)
            self.assertEqual(h.interrupted, [True, True])
            self.assertEqual([s[4] for s in h.series], [0, 0])

    def test_scale_does_not_reappear_on_first_change_of_verb(self):
        h = primed()
        shown, actual = (query('next', 'a'),), (query('next', 'b'),)
        with patch('phase_request_source_choice.extend', wraps=extend) as expansion:
            h.select(90, shown, (), (1,), notice=(85, 89))
            self.assertEqual(expansion.call_args.args[1], ('GET', 90, 90, 1, 0))
        h.reconcile(actual, (Result('next', 'b', 200, False),))
        self.assertEqual(h.interrupted, [True, False])
        self.assertEqual(h.series[1], ('GET', 90, 90, 1, 0))
        self.assertEqual(h.series[0], ('POST', 50, 80, 4, 0))

    def test_strict_notice_order_and_single_delivery(self):
        for cls, notice in ((EarlyHistory, (16, 18)), (NotifiedHistory, (19, 20)),
                            (NotifiedHistory, (19, 21)), (NotifiedHistory, (19, 18)),
                            (NotifiedHistory, (True, 19)), (NotifiedHistory, [18, 19])):
            h = seeded(cls)
            with self.assertRaises(ValueError):
                h.select(20, (query(),), PROOF, (0,), notice=notice)
            self.assertTrue(h.broken)
        for repeated in ((15, 19), (15, 29), (21, 29)):
            h = seeded(NotifiedHistory)
            h.select(20, (query(),), PROOF, (0,), notice=(15, 19))
            h.reconcile((query(),), (Result('ask', 'a', 200, False),))
            with self.assertRaises(ValueError):
                h.select(30, (query('next'),), (), (0,), notice=repeated)
            self.assertTrue(h.broken)
