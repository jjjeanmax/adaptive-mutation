"""Independent brute-force oracle for small integer flow tables."""
from itertools import product
import unittest

from .task_volume import assess, Volume


class VolumeChecks(unittest.TestCase):
    def test_exhaustive(self):
        for size in range(7):
            for r, c in product(range(size+1), repeat=2):
                rows, cols = (r, size-r), (c, size-c)
                tables = [(a, b, d, e) for a, b, d, e in product(range(size+1), repeat=4)
                          if (a+b, d+e) == rows and (a+d, b+e) == cols]
                xs = {t[0] for t in tables}
                for low in range(size+2):
                    for high in range(low, size+2):
                        acceptable = {x for x in xs if low <= x <= high}
                        status = "within" if acceptable == xs else (
                            "violation" if not acceptable else "ambiguous")
                        self.assertEqual(assess(rows, cols, (low, high)),
                                         Volume(status, min(xs), max(xs)))
                for t in tables:
                    evidence = tuple((i//2, i%2, v) for i, v in enumerate(t))
                    for single in [(cell,) for cell in evidence]+[evidence]:
                        self.assertEqual(assess(rows, cols, (t[0], t[0]), single),
                                         Volume("within", t[0], t[0]))

    def test_invalid_is_not_a_violation(self):
        good = (6, 4)
        for args in [(None,good,good), (good,(5,6),(0,6)), (good,good,(8,1)),
                     (good,(True,9),(0,7)), (good,good,(-1,2)),
                     (good,good,(1,1),None)]:
            self.assertEqual(assess(*args), Volume("invalid"))
        for bad in [((0,0,1),), ((1,1,6),), ((0,0,3),(0,1,1)), ((0,0,2),(0,0,2)),
                    ((0,0,False),), ((-1,0,1),), ((2,0,2),), ((1,0,3.0),), ("",)]:
            self.assertEqual(assess(good,good,(4,5),bad), Volume("invalid"))

    def test_totals_alone_can_disprove(self):
        self.assertEqual(assess((9,1),(8,2),(0,6)), Volume("violation",7,8))

    def test_swap_at_equal_margins(self):
        n = (12, 12)
        self.assertEqual(assess(n,n,(4,7)), Volume("ambiguous",0,12))
        self.assertEqual(assess(n,n,(4,7),((0,1,3),)), Volume("violation",9,9))
        self.assertEqual(assess(n,n,(4,7),((1,1,7),)), Volume("within",7,7))
