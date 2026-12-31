import unittest

from phase_context_history381 import ContextHistory, normalize, EMPTY, SAME, NEW, UNKNOWN


class VisibleContext(unittest.TestCase):
    def setUp(self):
        day1 = [('a', (4,3,2,1)), ('b', (7,2,1))]
        day2 = [('a', (4,2,1)), ('b', (7,3,1))]
        self.h = ContextHistory([(1, day1), (2, day1), (86401, day2)])

    def test_equal_endpoint_different_context(self):
        self.assertEqual(self.h.evaluate(90000,[('a',[4,6,1])])['a'],
                         (SAME, NEW, NEW, NEW, NEW))
        self.assertEqual(self.h.evaluate(90000,[('a',[4,4,2,1,1])])['a'],
                         (SAME, SAME, SAME, SAME, SAME))
        self.assertFalse(self.h.automatic_defender_action_authorized)

    def test_unknown_local_and_one_day(self):
        self.assertEqual(self.h.evaluate(90000,[('c',[3,1])])['c'],
                         (SAME,SAME,UNKNOWN,UNKNOWN,UNKNOWN))
        self.assertEqual(self.h.evaluate(90000,[('a',[3,1])])['a'],
                         (SAME,SAME,NEW,NEW,UNKNOWN))
        self.assertEqual(self.h.evaluate(90000,[('a',[1,1])])['a'],
                         (SAME,UNKNOWN,UNKNOWN,NEW,UNKNOWN))

    def test_order_and_empty(self):
        rows = [('z',[3,1])]
        for t in (86400,86401,True):
            with self.assertRaises(ValueError):
                self.h.evaluate(t,rows)
        with self.assertRaises(ValueError):
            ContextHistory([(2,rows),(1,rows)])
        self.assertEqual(ContextHistory([]).evaluate(100,rows)['z'], EMPTY)
        model = ContextHistory([(1,rows),(2,rows)])
        self.assertEqual(model.evaluate(9,rows)['z'].two_days, UNKNOWN)

    def test_no_self_training_or_majority(self):
        a,b = ('a',[6,1]), ('a',[3,1])
        self.assertEqual(self.h.evaluate(90000,[a,a,b])['a'],EMPTY)
        self.assertEqual(self.h.evaluate(90000,[b,a,a])['a'],EMPTY)
        self.assertEqual(self.h.evaluate(90001,[a])['a'].edge,NEW)
        self.assertEqual(self.h.evaluate(90002,[a])['a'].edge,NEW)
        h = ContextHistory([(1,[a,b])])
        self.assertEqual(h.evaluate(2,[a])['a'],EMPTY)

    def test_invalid_is_unknown(self):
        for v in (None, [], [True], [0,5], [2**32], ['7'], [[1,2],5]):
            self.assertIsNone(normalize(v))
            self.assertEqual(self.h.evaluate(90001,[('a',v)])['a'],EMPTY)
        with self.assertRaises(ValueError):
            self.h.evaluate(90001,[('',[2,1])])
