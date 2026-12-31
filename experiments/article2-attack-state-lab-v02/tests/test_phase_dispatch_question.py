"""Exhaustive decision trees over small admissible dispatch schedules."""
from fractions import Fraction
from itertools import permutations
from random import Random
import unittest

from phase_joint_dispatch import Batch, Links, accept
from phase_dispatch_question import Question, ask, resolve


MECHANISM = {"list": 2, "reserve": 4, "lookup": 8, "forward": 16, "store": 32}


def assignments(links):
    """Enumerate pairs (attempt->order, attempt->destination) without the solver."""
    n = len(links.ij)
    for owners in permutations(range(n)):
        if any(not links.ij[i] & (1 << j) for j, i in enumerate(owners)):
            continue
        for targets in permutations(range(n)):
            if all(links.jk[j] & (1 << k) and links.ik[owners[j]] & (1 << k)
                   for j, k in enumerate(targets)):
                yield tuple(zip(owners, targets, strict=True))


def alternatives(plans, n):
    """All possible answers for every query, indexed by the reported attempt."""
    groups = {}
    for i in range(n):
        branches = {}
        for plan in plans:
            j, = (j for j, (owner, _) in enumerate(plan) if owner == i)
            branches.setdefault(j, []).append(plan)
        if len(branches) > 1:
            groups[i] = branches
    return groups


def exact_count(plans):
    return sum(len(set(pairs)) == 1 for pairs in zip(*plans, strict=True))


def guaranteed(branches):
    hits = [exact_count(plans) for plans in branches.values()]
    return min(hits), Fraction(sum(hits), len(hits))


def expected_answers(batch, plans):
    masks, phases = [], []
    for op, pairs in zip(batch.operations, zip(*plans, strict=True), strict=True):
        masks.append(sum(1 << (i*len(batch.operations)+k) for i, k in set(pairs)))
        possible = {batch.incident[i] for i, _ in pairs}
        phases.append((1 if possible != {True} else 0) |
                      (MECHANISM[op] if possible != {False} else 0))
    return tuple(masks), tuple(phases)


class QuestionTests(unittest.TestCase):
    def assertUnknown(self, batch, result, reason):
        n = len(batch.operations)
        self.assertIs(result.batch, batch)
        self.assertIsNone(accept(batch, result))
        self.assertEqual(result.status, reason)
        self.assertEqual(result.pairs, ((1 << (n*n))-1,)*n)
        self.assertEqual(result.phases, (63,)*n)

    def checkAll(self, links):
        b = links.batch
        n = len(b.operations)
        plans = tuple(assignments(links))
        groups = alternatives(plans, n)
        for first in (False, True):
            request = ask(b, links, first=first)
            if not groups:
                self.assertIsNone(request)
                continue
            expected = min(groups) if first else max(groups, key=lambda i: (*guaranteed(groups[i]), -i))
            self.assertIs(request.links, links)
            self.assertEqual(request.order, expected, links)
            branches = groups[expected]
            actual_counts = []
            for j in range(n):
                result = resolve(b, links, request, (request, j))
                if j not in branches:
                    self.assertUnknown(b, result, "inconsistent")
                    continue
                self.assertIs(accept(b, result), result)
                self.assertEqual((result.pairs, result.phases), expected_answers(b, branches[j]))
                actual_counts.append(sum(mask.bit_count() == 1 for mask in result.pairs))
            self.assertEqual(min(actual_counts), guaranteed(branches)[0])

    def test_all_permutations_for_random_graphs(self):
        rng = Random(393103)
        for n, trials in ((1, 8), (2, 45), (3, 80), (4, 65), (5, 25)):
            for trial in range(trials):
                b = Batch(tuple(rng.choice(tuple(MECHANISM)) for _ in range(n)),
                          tuple(rng.choice((None, True, False)) for _ in range(n)))
                rows = [[rng.randrange(1 << n) for _ in range(n)] for _ in range(3)]
                if trial % 4:
                    # Preserve one or two chosen legal assignments; the oracle
                    # must still enumerate every other combination of edges.
                    for _ in range(1+trial % 2):
                        x, y = rng.sample(range(n), n), rng.sample(range(n), n)
                        for i, j in enumerate(x):
                            rows[0][i] |= 1 << j
                            rows[1][j] |= 1 << y[i]
                            rows[2][i] |= 1 << y[i]
                self.checkAll(Links(b, *map(tuple, rows)))

    def test_prefers_strict_minimum_over_first_ambiguous_order(self):
        b = Batch(("list",)*3, (True, False, None))
        links = Links(b, (7, 7, 6), (3, 4, 2), (5, 7, 7))
        groups = alternatives(tuple(assignments(links)), 3)
        self.assertEqual([guaranteed(groups[i]) for i in range(3)], [(1, 2), (3, 3), (1, 2)])
        self.assertEqual(ask(b, links, first=True).order, 0)
        self.assertEqual(ask(b, links).order, 1)
        self.checkAll(links)

    def test_equal_worst_case_uses_unweighted_branch_mean_then_order(self):
        b = Batch(("forward",)*3, (None,)*3)
        links = Links(b, (7, 6, 5), (7, 6, 5), (7, 7, 3))
        groups = alternatives(tuple(assignments(links)), 3)
        self.assertEqual([guaranteed(groups[i]) for i in range(3)],
                         [(0, Fraction(1, 3)), (0, 0), (0, Fraction(1, 2))])
        self.assertEqual(ask(b, links).order, 2)
        self.checkAll(links)
        equal = Links(b, (7,)*3, (7,)*3, (7,)*3)
        self.assertEqual(ask(b, equal).order, 0)
        self.checkAll(equal)

    def test_unknown_roles_do_not_steer_query_or_binding(self):
        baseline = None
        for labels in ((True, False, None), (False, False, True), (None,)*3):
            b = Batch(("lookup", "store", "reserve"), labels)
            links = Links(b, (7, 7, 6), (3, 4, 2), (5, 7, 7))
            request = ask(b, links)
            result = resolve(b, links, request, (request, 0))
            self.assertIsNotNone(accept(b, result))
            self.assertTrue(all(m.bit_count() == 1 for m in result.pairs))
            signature = (request.order, result.pairs)
            if baseline is None:
                baseline = signature
            self.assertEqual(signature, baseline)
            if all(label is None for label in labels):
                self.assertEqual(result.phases, (9, 33, 5))

    def test_no_question_for_fixed_orders_even_if_destinations_unknown(self):
        b = Batch(("list",)*2, (False, True))
        self.checkAll(Links(b, (1, 2), (3, 3), (3, 3)))
        self.checkAll(Links(b, (1, 1), (3, 3), (3, 3)))
        impossible = Links(b, (0, 3), (3, 3), (3, 3))
        request = Question(impossible, 1)
        self.assertUnknown(b, resolve(b, impossible, request, (request, 0)), "inconsistent")
        # Ambiguous input rows with only one feasible global schedule.
        c = Batch(("list",)*3, (False, True, None))
        self.checkAll(Links(c, (3, 5, 6), (3, 5, 6), (7, 5, 6)))

    def test_stale_batch_snapshot_or_question(self):
        b = Batch(("list",)*2, (True, None))
        links = Links(b, (3, 3), (3, 3), (3, 3))
        request = ask(b, links)
        response = (request, 1)
        newer = ask(b, links)
        self.assertEqual(newer, request)
        self.assertIsNot(newer, request)
        self.assertUnknown(b, resolve(b, links, newer, response), "unbound")
        self.assertUnknown(b, resolve(b, Links(*links), request, response), "unbound")
        for replacement in (Batch(b.operations, b.incident),
                            Batch(b.operations, b.incident, closed=False)):
            self.assertIsNone(ask(replacement, links))
            self.assertUnknown(replacement, resolve(replacement, links, request, response),
                               "unbound")
            fresh = links._replace(batch=replacement)
            self.assertUnknown(replacement, resolve(replacement, fresh, request, response),
                               "unbound")
            if not replacement.closed:
                self.assertIsNone(ask(replacement, fresh))
                invalid = Question(fresh, 0)
                self.assertUnknown(replacement, resolve(replacement, fresh, invalid, (invalid, 0)),
                                   "unbound")

    def test_invalid_order_or_response(self):
        b = Batch(("list",)*2, (True, False))
        links = Links(b, (3, 3), (3, 3), (3, 3))
        request = ask(b, links)
        for bad in (None, True, 0.0, -1, 2, "0"):
            invalid = Question(links, bad)
            self.assertUnknown(b, resolve(b, links, invalid, (invalid, 0)), "unbound")
            self.assertUnknown(b, resolve(b, links, request, (request, bad)), "unbound")
        for response in (None, (), (request,), (request, 0, 1), [request, 0], (None, 0)):
            self.assertUnknown(b, resolve(b, links, request, response), "unbound")
        with self.assertRaises(ValueError):
            resolve(None, links, request, (request, 0))


class PhaseQuestionTests(unittest.TestCase):
    def test_return_valid_index_after_phase_tie(self):
        b = Batch(("list","list","list"), (True,False,True))
        x = Links(b, (7,7,6), (3,4,2), (5,7,7))
        q = ask(b, x, phases=True)
        self.assertIn(q.order, range(3))
        for candidate in assignments(x):
            j = next(j for j, (i, _) in enumerate(candidate) if i == q.order)
            a = resolve(b, x, q, (q,j))
            self.assertIsNotNone(accept(b,a))

    def test_skip_when_only_destinations_or_no_role_gain(self):
        for roles in ((None,None), (False,False), (True,True)):
            b = Batch(("reserve","reserve"), roles)
            x = Links(b, (3,3), (3,3), (3,3))
            self.assertIsNone(ask(b, x, phases=True))
            self.assertIsNotNone(ask(b, x))


if __name__ == "__main__":
    unittest.main()
