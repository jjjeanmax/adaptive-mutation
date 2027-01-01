import random
import unittest

from phase_case_competing430 import ContextFit, History, age, context
from phase_case_profile import Alert, LABELS


class Competing(unittest.TestCase):
    def test_strictly_prior_and_ties(self):
        for rows in [(('x', 1), ('y', 2), ('x', 2)), (('x', 2), ('x', 1), ('y', 2))]:
            h = History()
            self.assertEqual(h.before(10, rows), (((0, 0, 0, 0), None),)*3)
            self.assertEqual(h.before(11, (('x', 2),))[0], ((3, 2, 2, 1), (0, 0, 0, 0)))
            with self.assertRaises(ValueError):
                h.before(11, rows)

    def test_missing_and_new_user(self):
        h = History()
        h.before(1, (('x', 1), ('y', None)))
        self.assertEqual(h.before(2, (('x', None), ('x', 2))),
                         ((None, None), ((1, 0, 1, 0), None)))

    def test_same_margins_different_order(self):
        def replay(first, second):
            h = History()
            for t, row in enumerate([first, second, ('x', 1)], 1):
                h.before(t, (row,))
            return h.before(4, (('x', 1),))[0]
        a, b = ('x', 2), ('y', 1)
        left, right = replay(a, b), replay(b, a)
        self.assertEqual(left[0], right[0])
        self.assertEqual(left[1], (0, 0, 0, 1))
        self.assertEqual(right[1], (0, 0, 0, -1))
        est = ContextFit()
        alert = Alert('c', 'x', (('User', 'role'),))
        est.add([(alert, left)], LABELS[0])
        est.add([(alert, right)], LABELS[1])
        model = est.freeze()
        l, r = model.predict(alert, left), model.predict(alert, right)
        self.assertEqual(l[:-1], r[:-1])
        self.assertGreater(l[-1][0], r[-1][0])

    def test_delay_boundary(self):
        h = History(lag=3)
        rows = (('q', 2),)
        h.before(7, rows)
        self.assertEqual(h.before(10, rows)[0][1], None)
        self.assertEqual(h.before(11, rows)[0][1], (0, 4, 4, 0))
        self.assertEqual([age(t, 0) for t in (299, 300, 3600, 86400)], [0, 1, 2, 3])
        with self.assertRaises(ValueError):
            age(2, 2)

    def test_compare_to_full_history(self):
        for lag, omit in [(0, 0), (12, 0), (0, 5), (1, 3)]:
            h, rng, past = History(lag, omit), random.Random(430), []
            for t in range(90):
                rows = tuple((rng.choice('abcd'), rng.choice((None, 0, 1, 2)))
                             for _ in range(6))
                for (d, u), (_, output) in zip(rows, h.before(t, rows), strict=True):
                    def latest(pred):
                        return max((j for j, k, v in past if j + lag < t and pred(k, v)),
                                   default=None)
                    same = latest(lambda k, v: k == d and v == u)
                    a = latest(lambda k, v: k != d and v == u)
                    b = latest(lambda k, v: k == d and v != u)
                    want = None if same is None and a is None else context(t, same, a, b)
                    self.assertEqual(output, want)
                if not omit or t % omit:
                    past.extend((t, d, u) for d, u in rows if u is not None)


if __name__ == '__main__':
    unittest.main()
