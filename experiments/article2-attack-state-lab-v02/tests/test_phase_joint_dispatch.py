"""Compare all three diagnostics to independent finite relation enumeration."""
from functools import lru_cache
from itertools import permutations, product
from random import Random
import unittest

from phase_joint_dispatch import ALL, Answer, Batch, Links, accept, project, solve


METHODS = ("local", "separate", "joint")
PHASE = {"list": 2, "reserve": 4, "lookup": 8, "forward": 16, "store": 32}
EXAMPLE = ((3, 5, 6), (3, 5, 6), (7, 5, 6))


@lru_cache(maxsize=1024)
def matchings(rows):
    """All bijections by explicit permutation, without a search tree or masks of used nodes."""
    return tuple(p for p in permutations(range(len(rows)))
                 if all(rows[r] & (1 << col) for r, col in enumerate(p)))


def oracle(links, method):
    batch, ij, jk, ik = links
    n = len(ij)
    triples = set()
    count = 0
    if method == "joint":
        # A schedule consists of an attempt permutation and an independently
        # chosen destination permutation indexed by the same orders.
        for attempts, dests in product(matchings(ij), matchings(ik)):
            if all(jk[j] & (1 << k) for j, k in zip(attempts, dests, strict=True)):
                count += 1
                triples.update((i, j, dests[i]) for i, j in enumerate(attempts))
    else:
        def relation(rows):
            if method == "separate":
                return {edge for p in matchings(rows) for edge in enumerate(p)}
            return {(i, j) for i, j in product(range(n), repeat=2) if rows[i] & (1 << j)}
        left, right, ends = map(relation, (ij, jk, ik))
        triples = {(i, j, k) for i, j in left for h, k in right if j == h and (i, k) in ends}
    pairs, phases = [0]*n, [0]*n
    for i, j, k in triples:
        pairs[j] |= 1 << (i*n+k)
        owner = batch.incident[i]
        for incident in ((True, False) if owner is None else (owner,)):
            phases[j] |= PHASE[batch.operations[j]] if incident else 1
    if not all(pairs):
        return "inconsistent", ((1 << (n*n))-1,)*n, (63,)*n, count
    return "ok", tuple(pairs), tuple(phases), count


class JointDispatchTests(unittest.TestCase):
    def compare(self, links):
        for method in METHODS:
            answer = solve(links.batch, links, method)
            self.assertIs(answer.batch, links.batch)
            self.assertEqual((answer.status, answer.pairs, answer.phases),
                             oracle(links, method)[:3], (method, links))

    def test_all_relations_on_one_and_two_nodes(self):
        # Includes empty rows, wholly missing restrictions, and contradictions.
        total = 0
        for n in (1, 2):
            b = Batch(("list", "reserve")[:n], (True, None)[:n])
            rows = tuple(product(range(1 << n), repeat=n))
            for relations in product(rows, repeat=3):
                self.compare(Links(b, *relations))
                total += 1
        self.assertEqual(total, 8 + 4096)

    def test_three_projections_individually_ambiguous(self):
        b = Batch(("store", "list", "forward"), (True, False, None))
        links = Links(b, *EXAMPLE)
        self.assertEqual([len(matchings(rows)) for rows in EXAMPLE], [2, 2, 3])
        self.compare(links)
        local = solve(b, links, "local")
        self.assertEqual(local, solve(b, links, "separate"))
        self.assertTrue(all(x.bit_count() > 1 for x in local.pairs))
        self.assertEqual(oracle(links, "joint")[3], 1)
        self.assertEqual(solve(b, links), Answer(b, (8, 4, 128), (1, 2, 17), "ok"))

    def test_loss_of_each_prohibition(self):
        b = Batch(("lookup", "reserve", "list"), (None, True, False))
        original = solve(b, Links(b, *EXAMPLE))
        counts = []
        for layer, row, col in product(range(3), repeat=3):
            if EXAMPLE[layer][row] & (1 << col):
                continue
            expanded = [list(r) for r in EXAMPLE]
            expanded[layer][row] |= 1 << col
            links = Links(b, *map(tuple, expanded))
            self.compare(links)
            counts.append(oracle(links, "joint")[3])
            after = solve(b, links)
            self.assertNotEqual(original.pairs, after.pairs)
            for prev, new in zip(original.pairs+original.phases, after.pairs+after.phases):
                self.assertEqual(prev & new, prev)
        self.assertEqual(sorted(counts), [2]*5+[3]*3)

    def test_random_larger_batches(self):
        rng = Random(391042)
        for n, repeat in ((3, 120), (4, 90), (5, 40)):
            for trial in range(repeat):
                b = Batch(tuple(rng.choice(tuple(PHASE)) for _ in range(n)),
                          tuple(rng.choice((True, False, None)) for _ in range(n)))
                rows = [[rng.randrange(1 << n) for _ in range(n)] for _ in range(3)]
                if trial % 2:
                    # Preserve one simultaneous assignment while varying alternatives.
                    p = rng.sample(range(n), n)
                    q = rng.sample(range(n), n)
                    for i, j in enumerate(p):
                        rows[0][i] |= 1 << j
                        rows[1][j] |= 1 << q[j]
                        rows[2][i] |= 1 << q[j]
                self.compare(Links(b, *map(tuple, rows)))

    def test_role_projection_and_missing_owner(self):
        row = tuple(1 << i for i in range(5))
        for roles in ((False,)*5, (True,)*5, (None,)*5):
            b = Batch(tuple(PHASE), roles)
            a = solve(b, Links(b, row, row, row))
            self.assertEqual(a.status, "ok")
            self.assertEqual(a.pairs, tuple(1 << (6*i) for i in range(5)))
            wanted = {False: (1,)*5, True: (2, 4, 8, 16, 32), None: (3, 5, 9, 17, 33)}
            self.assertEqual(a.phases, wanted[roles[0]])
        b = Batch(("list", "store"), (False, True))
        self.assertEqual(solve(b, Links(b, *((3, 3),)*3)).phases, (3, 33))
        for bad in ((), (1,), (1, 1, 1), (0, 1), (1, -1), (1, True), (1, 16), (1.0, 1)):
            self.assertEqual(project(b, bad), (ALL, ALL))

    def assertUnknown(self, b, answer, reason):
        n = len(b.operations)
        self.assertEqual(answer, Answer(b, ((1 << (n*n))-1,)*n, (63,)*n, reason))
        self.assertIsNone(accept(b, answer))

    def test_cancelled_replaced_and_foreign_handles(self):
        b = Batch(("reserve",), (True,))
        same = Batch(b.operations, b.incident)
        cancelled = Batch(b.operations, b.incident, False)
        links = Links(b, (1,), (1,), (1,))
        a = solve(b, links)
        self.assertIs(accept(b, a), a)
        self.assertIsNone(accept(None, a))
        self.assertIsNone(accept(same, a))
        self.assertIsNone(accept(cancelled, a._replace(batch=cancelled)))
        self.assertIsNone(accept(b, tuple(a)))
        self.assertUnknown(same, solve(same, links), "unbound")
        self.assertUnknown(cancelled, solve(cancelled, links._replace(batch=cancelled)), "unbound")
        self.assertEqual(project(cancelled, (1,)), (ALL,))
        for bad in (None, tuple(links), links._replace(batch=None)):
            self.assertUnknown(b, solve(b, bad), "unbound")
        self.assertEqual(solve(same, links._replace(batch=same)).status, "ok")

    def test_batch_and_relation_validation(self):
        for args in (((), ()), (("list",)*9, (None,)*9), (("list",), ()),
                     (["list"], (True,)), (("list",), [False]), (("GET",), (None,)),
                     (("list",), (0,)), (("list",), (1,)), (("list",), (False,), 1)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                Batch(*args)
        b = Batch(("lookup", "store"), (None, False))
        links = Links(b, (1, 2), (1, 2), (1, 2))
        for field in ("ij", "jk", "ik"):
            for bad in (None, [1, 2], (1,), (1, 2, 3), (1, -1), (1, 4), (True, 2), (1, 2.0)):
                self.assertUnknown(b, solve(b, links._replace(**{field: bad})), "invalid")
        with self.assertRaises(ValueError):
            solve(None, links)
        with self.assertRaises(ValueError):
            solve(b, links, "greedy")

    def test_budget_and_infeasible_outcomes_are_not_accepted(self):
        b = Batch(("store", "list"), (False, True))
        links = Links(b, (3, 3), (3, 3), (3, 3))
        for method in METHODS:
            for bad in (True, 0, -1, 1.0, None):
                self.assertUnknown(b, solve(b, links, method, bad), "limit")
            self.assertUnknown(b, solve(b, links._replace(jk=(3, 0)), method), "inconsistent")
        for method in ("joint", "separate"):
            # With budget 3, one complete assignment fits but not all alternatives.
            self.assertUnknown(b, solve(b, links, method, budget=3), "limit")
            self.assertEqual(solve(b, links, method).status, "ok")
        b = Batch(("list",)*8, (False,)*8)
        unique = tuple(1 << i for i in range(8))
        links = Links(b, unique, unique, unique)
        self.assertUnknown(b, solve(b, links, budget=8), "limit")
        self.assertEqual(solve(b, links, budget=9).pairs, tuple(1 << (9*i) for i in range(8)))


if __name__ == "__main__":
    unittest.main()
