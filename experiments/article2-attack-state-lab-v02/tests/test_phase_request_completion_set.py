"""Compare passive tree completions with fully enumerated, unmasked histories."""
from itertools import product
from random import Random
import unittest

from phase_request_arrival import Arrival
from phase_request_completion_set import CompletionArrival, CompletionModel, _walk
from phase_request_continuation_set import ContinuationArrival
from phase_request_dispatch_tree import compile_tree
from phase_request_handler_history import (CATALOG, COUNT, DESCRIBE, FORWARD,
                                           OPEN, READ_REMOTE, UNMAPPED, signature)
from phase_request_two_lines import ALL, METHOD, SCALE, apply, tree, winner
from phase_request_worker_history import Call, Result, Seen


def kinds(verb, kind):
    if kind:
        return (kind,)
    if verb == 0:
        return DESCRIBE, CATALOG, READ_REMOTE, UNMAPPED
    return OPEN, FORWARD, UNMAPPED


def completions(history):
    choices = []
    for verb, mark, key in history:
        service, kind = divmod(key, COUNT)
        choices.append([(verb, code, service * COUNT + value)
                        for code in ((mark,) if mark else (1, 2))
                        for value in kinds(verb, kind)])
    return product(*choices)


def model(rows):
    return dict(phase=rows, owner=[[-1, SCALE, 0]], threshold=50,
                cuts=[50] * 6, lookup=[ALL] * COUNT)


def leaf(q):
    return [-1, *(SCALE if i == q else 0 for i in range(6))]


def require(*conditions):
    """Only reach the second leaf when each (index, cut, go_right) holds."""
    n = len(conditions)
    rows = []
    for i, (index, cut, right) in enumerate(conditions):
        onward = i + 1 if i + 1 < n else n + 1
        rows.append([index, cut, n, onward] if right else [index, cut, onward, n])
    return model(rows + [leaf(0), leaf(1)])


class Exhaustive(unittest.TestCase):
    def compare(self, spec, history, method='GET', service=2, kind=CATALOG):
        # Evaluate the original tree on dense signatures. Do not reuse the
        # partial traversal or its projected feature or feasibility functions.
        predict = tree(spec['phase'], 6, len(signature((), method, service, kind)))
        nodes, root = compile_tree(spec)
        verb = METHOD[method]
        expected = set()
        for value in kinds(verb, kind):
            possible = set()
            for h in completions(history):
                vote = winner(predict(signature(h, method, service, value)))
                possible.add((apply(vote, spec['threshold']), apply(vote, 81)))
            self.assertEqual(_walk(nodes, root, history, verb, service, value), possible)
            expected.update((value, pair) for pair in possible)
        self.assertEqual(CompletionModel(spec).resolve(history, method, service, kind), expected)
        return {pair for _, pair in expected}

    def test_status_aliases_and_repeated_tests(self):
        h = ((1, 0, COUNT + OPEN), (0, 0, 2 * COUNT))
        for conditions in (
            ((7, 3, False), (15, 3, True)),  # Same POST in two projections.
            ((4, 3, True), (7, 3, False), (4, 3, False)),
            ((26, 1, True), (27, 1, True), (26, 3, True)),
            ((25, 1, True),), ((30, 1, True),),  # No loss in a completion.
        ):
            with self.subTest(path=conditions):
                self.assertEqual(self.compare(require(*conditions), h), {(1, 1)})

    def test_nested_windows_and_fixed_marks(self):
        h = ((1, 2, OPEN),) + ((0, 0, CATALOG),) * 4
        # An older known failure prevents five successes. A successful
        # suffix cannot have fewer successes when the window is extended.
        for path in (((31, 9, True),), ((26, 5, True), (31, 5, False)),
                     ((32, 3, False), (27, 1, True))):
            self.assertEqual(self.compare(require(*path), h), {(1, 1)})
        spec = require((31, 5, True), (26, 7, False), (32, 3, True))
        self.assertEqual(self.compare(spec, h), {(1, 1), (2, 2)})

    def test_old_post_and_absent_lags(self):
        h = ((1, 0, OPEN),) + ((0, 2, DESCRIBE),) * 12
        # The old POST can succeed even though all twelve recent rows failed.
        spec = require((15, 3, False), (31, 1, False), (32, 23, True))
        self.assertEqual(self.compare(spec, h), {(1, 1), (2, 2)})
        spec = require((4, -1, False), (15, -1, False), (33 + COUNT, 1, False))
        self.assertEqual(self.compare(spec, ()), {(2, 2)})

    def test_all_status_patterns_at_the_short_window_boundary(self):
        # Latest three POSTs are at lags 0, 3 and 4. Every masked record
        # must have the same value wherever it appears in the tree.
        spec = require((17, 3, False), (31, 5, True), (27, 3, True),
                       (15, 3, False), (13, 3, True), (16, 3, True))
        for marks in product((0, 1, 2), repeat=5):
            h = tuple((v, m, OPEN if v else CATALOG)
                      for v, m in zip((1, 1, 0, 0, 1), marks))
            with self.subTest(marks=marks):
                self.compare(spec, h)

    def test_one_kind_per_lag_and_method(self):
        h = ((1, 0, 3 * COUNT), (0, 0, 2 * COUNT))
        one, two = 33 + COUNT, 33 + 2 * COUNT
        for path in (((one + OPEN, 1, True),), ((two + CATALOG, 1, True),),
                     ((one + DESCRIBE, 1, True), (one + CATALOG, 1, True)),
                     ((two + OPEN, 1, False), (one + DESCRIBE, 1, True),
                      (two + OPEN, 1, True))):
            self.assertEqual(self.compare(require(*path), h), {(1, 1)})
        spec = require((33 + OPEN, 1, True), (two + OPEN, 1, True))
        self.assertEqual(self.compare(spec, h, 'POST', kind=0), {(1, 1), (2, 2)})
        self.assertEqual(self.compare(spec, h, 'GET', kind=0), {(1, 1)})

    def test_mixed_dispatch_trees(self):
        rng = Random(260)
        h = ((0, 0, 2 * COUNT), (1, 1, COUNT), (0, 0, CATALOG), (1, 0, 0))
        for sample in range(12):
            rows = []
            for i in range(31):
                index = rng.randrange(33 + 5 * COUNT)
                cut = rng.choice((-1, 1, 3, 5)) if index < 33 else 1
                rows.append([index, cut, 2 * i + 1, 2 * i + 2])
            rows += [leaf(rng.randrange(6)) for _ in range(30)]
            rows += [[-1, 600000, 400000, 0, 0, 0, 0],
                     [-1, 500000, 500000, 0, 0, 0, 0]]
            with self.subTest(sample=sample):
                self.compare(model(rows), h, ('GET', 'POST')[sample % 2], kind=0)

    def test_opening_recovery_requires_matching_witness(self):
        estimator = CompletionModel(model([leaf(0)]))
        for recover, witness, status, expected in (
            (False, True, None, ALL), (True, None, None, ALL),
            (True, False, None, ALL), (True, True, 401, ALL),
            (True, True, None, 1),
        ):
            observer = CompletionArrival(estimator, recover=recover)
            observer.begin(10, Call('first', 'a', 'POST', 2, 0))
            seen = observer.close(Result('first', 'b', status, False), witness)
            answer = observer.begin(10, Call('second', 'b', 'GET', 2, CATALOG), proof=seen)
            self.assertEqual(answer, (expected, expected, ALL))

    def test_preserve_observed_choice_when_old_code_is_missing(self):
        # The opening is known. Its predecessor may have ended either way.
        spec = require((7, 3, True))
        observer = CompletionArrival(CompletionModel(spec))
        observer.begin(10, Call('first', 'a', 'GET', 2, CATALOG))
        observer.close(Result('first', 'a', None, False))
        observer.begin(10, Call('open', 'a', 'POST', 2, OPEN))
        proof = observer.close(Result('open', 'b', 200, False), True)
        answer = observer.begin(10, Call('next', 'b', 'GET', 2, CATALOG), proof=proof)
        self.assertEqual(answer, (1, 1 | 2, ALL))


class Continuations(unittest.TestCase):
    def estimate(self, engine, spec, kind):
        obs = engine(CompletionModel(spec))
        obs.begin(10, Call('start', 'a', 'POST', 2, OPEN))
        obs.close(Result('start', 'b', 200, False), witness=True)
        for at in (20, 30, 40, 50):
            receipt = (Seen('start', 'b', 10),) if at == 20 else ()
            obs.begin(at, Call(str(at), 'b', 'GET', 2, CATALOG), receipt)
            obs.close(Result(str(at), 'b', 200, False))
        obs.begin(60, Call('move', 'b', 'POST', 2, FORWARD))
        obs.close(Result('move', 'b', 200, True))
        # Age 27 is exactly 90% of the preceding 30-tick run. Another
        # request at tick 87 can invalidate the unique-transfer test.
        return obs.begin(87, Call('next', 'b', 'POST', 2, kind))

    def test_keep_existing_continuations_even_without_loss(self):
        spec = model([leaf(4)])
        self.assertEqual(self.estimate(Arrival, spec, FORWARD), (16, 49, 16))
        self.assertEqual(self.estimate(CompletionArrival, spec, FORWARD), (16, 16, 16))
        self.assertEqual(self.estimate(ContinuationArrival, spec, FORWARD), (16, 49, 16))

    def test_continue_each_possible_kind_not_only_the_observed_one(self):
        spec = model([[33 + FORWARD, 1, 1, 2], leaf(0), leaf(4)])
        self.assertEqual(self.estimate(Arrival, spec, 0), (1, 1, 1))
        self.assertEqual(self.estimate(CompletionArrival, spec, 0), (1, 17, 1))
        union = 0
        for value in kinds(1, 0):
            union |= self.estimate(Arrival, spec, value).safe
        self.assertEqual(union, 49)
        self.assertEqual(self.estimate(ContinuationArrival, spec, 0), (1, union, 1))
