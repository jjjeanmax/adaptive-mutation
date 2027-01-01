"""Independent enumeration of perfect allocations for small bipartite graphs."""
from collections import Counter
from itertools import combinations, permutations, product
from random import Random
import unittest

from phase_allocation443 import feasible


def oracle(rows):
    possible = [set() for _ in rows]
    for targets in permutations(range(len(rows))):
        if all(dst in options for dst, options in zip(targets, rows, strict=True)):
            for source, dst in enumerate(targets):
                possible[source].add(dst)
    return tuple(map(frozenset, possible))


class AllocationOracleTest(unittest.TestCase):
    def check_graph(self, rows):
        expected = oracle(rows)
        for focus, choices in enumerate(expected):
            answer = feasible(rows, focus)
            self.assertIs(type(answer), frozenset)
            self.assertEqual(answer, choices, (rows, focus))
        return expected

    def test_all_graphs_through_three(self):
        graphs = 0
        for n in range(1, 4):
            options = [frozenset(j for j in range(n) if mask & (1 << j))
                       for mask in range(1 << n)]
            for rows in product(options, repeat=n):
                self.check_graph(rows)
                graphs += 1
        self.assertEqual(graphs, 2 + 16 + 512)

    def test_four_by_four_experiment(self):
        # The degree sequence and local options are identical in all cases.
        counts = Counter()
        pairs = tuple(map(frozenset, combinations(range(4), 2)))
        for b, c, d in product(pairs, pairs, range(4)):
            rows = (frozenset((0, 1)), b, c, frozenset((d,)))
            if tuple(sum(j in r for r in rows) for j in range(4)) != (2, 2, 2, 1):
                continue
            counts[self.check_graph(rows)[0]] += 1
        self.assertEqual(counts, {frozenset([0]): 4, frozenset([1]): 4,
                                  frozenset([0, 1]): 4})

    def test_larger_sparse_dense_and_deficient_graphs(self):
        rng = Random(443)
        for n in range(4, 8):
            vertices = frozenset(range(n))
            # all columns covered and no empty row, but two need the same sole slot
            self.check_graph((frozenset([0]),)*2 + (vertices,)*(n-2))
            self.check_graph((vertices,)*n)
            self.check_graph(tuple(frozenset(range(i+1)) for i in range(n)))
            self.check_graph(tuple(frozenset([i, (i+1) % n]) for i in range(n)))
            for density in (0.15, 0.45, 0.80):
                for _ in range(4):
                    rows = tuple(frozenset(j for j in range(n) if rng.random() < density)
                                 for _ in range(n))
                    self.check_graph(rows)
                    guaranteed = rng.sample(range(n), n)
                    self.check_graph(tuple(r | {j} for r, j in zip(rows, guaranteed, strict=True)))


if __name__ == '__main__':
    unittest.main()
