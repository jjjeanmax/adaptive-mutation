from itertools import combinations, permutations, product
import unittest

from phase_receipt409 import (ANY, NONE, OBJECT, RELATION, PRIORS, Lease,
                              bounds, inspect, possibilities)


def same(x, y):
    return x - 10 == y


def reference(flags, prior):
    seen = {i for i, v in enumerate(flags) if v}
    if prior:
        seen.add(prior.bit_length() - 1)
    if {0, 1} <= seen:
        return RELATION
    if {2, 3} <= seen:
        return OBJECT
    return NONE


class Receipt(unittest.TestCase):
    def setUp(self):
        self.ref = tuple(range(4))
        self.aliases = tuple(range(10, 14))
        self.gen = object()
        self.book = Lease(self.gen, self.ref, self.aliases, same)

    def test_complete(self):
        for order, prior in product(permutations(self.aliases), PRIORS):
            flags = tuple(x < 12 for x in order)
            want = reference(flags, prior)
            self.assertEqual(inspect(self.ref, order, prior, same), want)
            self.assertEqual(self.book.predict(self.gen, order, prior), want)
            self.assertEqual(possibilities(want), want | 1)
            for i in range(4):
                lost = flags[:i] + (None,) + flags[i+1:]
                self.assertEqual(bounds(lost, prior), want)

    def test_exact_envelope(self):
        for flags, prior in product(product([None, True, False], repeat=4), (*PRIORS, None)):
            expected = 0
            for pair in combinations(range(4), 2):
                full = tuple(i in pair for i in range(4))
                if all(t is None or t == x for x, t in zip(full, flags)):
                    for last in PRIORS if prior is None else (prior,):
                        expected |= reference(full, last)
            self.assertEqual(bounds(flags, prior), expected or ANY)

    def test_malformed_and_ambiguous(self):
        for flags in [(True, False), (1, 1, 0, 0), (False,)*4, (True,)*4]:
            self.assertEqual(bounds(flags, 0), ANY)
        for k in (3, 5, -1, True, 2.0, 'bad'):
            self.assertEqual(bounds((True, True, False, False), k), ANY)
        self.assertEqual(bounds((True, False, True, False), None), ANY)
        self.assertEqual(bounds((None,)*4, 0), ANY)

    def test_reference_disagreement(self):
        for ref in [(0, 0, 2, 3), (0, 1, 2), (0, 1, 2, 4)]:
            self.assertEqual(inspect(ref, self.aliases, 0, same), ANY)
            book = Lease(self.gen, ref, self.aliases, same)
            self.assertEqual(book.predict(self.gen, self.aliases, 0), ANY)
        for order in [(10, 11, 12, 12), (10, 11, 12, 14), (10, 11, 12)]:
            self.assertEqual(inspect(self.ref, order, 0, same), ANY)
            self.assertEqual(self.book.predict(self.gen, order, 0), ANY)

    def test_lifetime(self):
        self.assertEqual(self.book.predict(object(), self.aliases, 0), ANY)
        self.assertEqual(self.book.predict(None, self.aliases, 0), ANY)
        self.book.close()
        self.assertEqual(self.book.predict(self.gen, self.aliases, 0), ANY)
        new = Lease(self.gen, self.ref[::-1], self.aliases, same)
        self.assertEqual(new.predict(self.gen, self.aliases, 0), OBJECT)

    def test_non_interchangeable_prior(self):
        order = (10, 12, 11, 13)
        self.assertEqual([self.book.predict(self.gen, order, k) for k in PRIORS],
                         [NONE, NONE, RELATION, NONE, OBJECT])
