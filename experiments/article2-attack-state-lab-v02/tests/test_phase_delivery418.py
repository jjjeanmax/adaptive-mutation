from itertools import product
import unittest

from phase_delivery418 import Projection, UNKNOWN
from phase_outputs418 import Outputs


class TestDelivery(unittest.TestCase):
    def setUp(self):
        self.handle = object()
        self.model = Outputs(((4, 1, 2), (4, 2, 1)), ((7, 7, 7), (7, 7, 7)))

    def test_one_flag(self):
        for method in (False, True):
            p = Projection(self.handle, 0, self.model, 4, independent=method)
            self.assertEqual(p.observe(self.handle, 0, 0).support, ((4, 3),))
            d = p.observe(self.handle, 0, None)
            self.assertEqual(d.necessary, (4, 0) if method else (4, 3))
            self.assertEqual(d.possible, (4, 3))
            self.assertEqual(len(d.support), 3 if method else 1)
            self.assertEqual((d.outside, d.later, d.phase_mask), (1, 3, 63))

    def test_hidden_stable_extra(self):
        d = Projection(self.handle, 1, self.model, 2).observe(self.handle, 1, None)
        self.assertEqual(d.outside, 2)
        self.assertEqual(d.phase_mask, 63)

    def test_unknown_shared_condition(self):
        model = self.model._replace(exact=((4, 1, 2), (2, 1, 4)))
        p = Projection(self.handle, 1, model, 4)
        for flag, expected in ((None, 3), (0, 1), (1, 2)):
            d = p.observe(self.handle, 1, flag)
            self.assertEqual(d.outside, expected)
        self.assertEqual(p.observe(self.handle, 1, None).support, ((2, 5), (4, 3)))

    def test_syntax_is_separate(self):
        p = Projection(self.handle, 0, self.model, 4, syntax=True)
        self.assertEqual(p.observe(self.handle, 0, 1).outside, 2)

    def test_replacement_and_invalid_tag(self):
        p = Projection(self.handle, 1, self.model, 4)
        for args in ((object(), 1, 0), (self.handle, 2, 1), (self.handle, 1, 2),
                     (self.handle, True, 0), (self.handle, 1, False)):
            self.assertIs(p.observe(*args), UNKNOWN)

    def test_partial_or_malformed(self):
        for model in (None, self.model._replace(exact=((1, 2, 3), (8, 2, 1)))):
            p = Projection(self.handle, 1, model, 4)
            self.assertIs(p.observe(self.handle, 1, 1), UNKNOWN)

    def test_projection_of_permutations(self):
        from itertools import permutations
        for a, b, field in product(permutations((1, 2, 4)), permutations((1, 2, 4)), (1, 2, 4)):
            p = Projection(self.handle, 0, Outputs((a, b), (a, b)), field)
            d = p.observe(self.handle, 0, None)
            self.assertEqual(set(d.support), {(r[0], 7 ^ r[0]) for r in (a, b)})
            self.assertEqual(d.outside, sum({1 if r[0] == field else 2 for r in (a, b)}))
