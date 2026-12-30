import math
import unittest

from phase_case_activity import Signal
from phase_case_precursor import PathHistory, augment, PastBins


def s(cat="a", org=1, obj="blind", typ="User", detector="1"):
    return Signal(org, ((cat, detector, "", "", typ, ""),), ((typ, obj),))


class PrecursorTests(unittest.TestCase):
    def test_ties_do_not_see_peers(self):
        for events in ((s(), s("b")), (s("b"), s())):
            h = PathHistory()
            self.assertEqual(h.batch(0, events), [(), ()])
            self.assertEqual(h.batch(1, (s(),))[0],
                             (("User", ((("a", "1"), ("b", "1")),)),))

    def test_partition(self):
        h = PathHistory()
        h.batch(1, (s(),))
        self.assertEqual(h.batch(2, (s(org=2), s(obj="else"), s(typ="File"))), [(), (), ()])

    def test_expiry_and_repeat(self):
        h = PathHistory(2)
        h.batch(0, (s(),))
        h.batch(1, (s("b"),))
        self.assertEqual(len(h.batch(2, (s("b"),))[0][0][1]), 2)
        self.assertEqual(h.batch(4, (s(),))[0], (("User", ((("b", "1"),),)),))
        self.assertEqual(h.batch(8, (s(),)), [()])
        self.assertEqual(len(h._states), 1)

    def test_bounded_order_only(self):
        def replay(a, b, obj):
            h = PathHistory()
            for at, x in enumerate(("z", a, b)):
                h.batch(at, (s(x, obj=obj),))
            e = s(obj=obj)
            traces = h.batch(4, (e,))[0]
            self.assertEqual(len(traces[0][1]), 2)
            return tuple(augment(e, ((0,),), traces, ordered=v) for v in (False, True))
        x = replay("x", "y", "private")
        y = replay("y", "x", "hidden")
        self.assertEqual(x[0], y[0])
        self.assertNotEqual(x[1], y[1])
        self.assertNotIn("private", str(x))

    def test_missing_group_not_learned(self):
        h = PathHistory()
        h.batch(0, (s(),), retain=False)
        self.assertEqual(h.batch(1, (s(),)), [()])
        self.assertEqual(augment(s(), (1,), (), ordered=True), (1,))

    def test_atomic_validation(self):
        h = PathHistory(1)
        h.batch(1, (s(),))
        for bad in ((s(obj=""),), (s(org=True),), (s(), None), (), [s()]):
            with self.assertRaises(ValueError):
                h.batch(5, bad)
        with self.assertRaises(ValueError):
            h.batch(1, (s(),))
        self.assertTrue(h.batch(2, (s(),))[0])

    def test_no_objects(self):
        self.assertEqual(PathHistory().batch(8, (s()._replace(objects=()),)), [()])

    def test_calibration(self):
        h = PastBins()
        self.assertEqual(h.predict(2, 1.), 1.)
        h.receive(3, 2, 1., False)
        h.receive(3, 2, .99, True)
        self.assertEqual(h.predict(4, 1.), 21/22)
        self.assertEqual(h.predict(4, 0.), 0.)
        self.assertEqual(h.predict(4, .94), .94)

    def test_review_clock(self):
        h = PastBins()
        h.predict(5, .2)
        for args in ((4, 1, .2, True), (5, 5, .2, True), (6, 1, 0., 1)):
            with self.assertRaises(ValueError):
                h.receive(*args)
        h.receive(6, 1, .2, True)
        with self.assertRaises(ValueError):
            h.predict(6, .2)
        for p in (True, -1, 1.01, math.nan, math.inf):
            with self.assertRaises(ValueError):
                h.predict(7, p)
