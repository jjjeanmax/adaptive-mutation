import unittest

from phase_retirement442 import Retirement, observed
from phase_short_memory424 import ShortMemory


def line(ops, last):
    return [(op, 200, last) for op in ops]


class TestRetirement(unittest.TestCase):
    def setUp(self):
        self.model = Retirement(ShortMemory(3, {}), [
            line("OOO", 2), line("CCC", 1), line("CCC", 0), line("HJH", 4)])

    def test_strict_delivery_and_match(self):
        self.assertTrue(observed('a', 2, 'a', 1))
        self.assertFalse(observed('a', 2, 'a', 2))
        self.assertFalse(observed('a', 2, 'a', 3))
        self.assertFalse(observed('a', 2, 'b', 1))
        self.assertFalse(observed('a', 2, None, None))
        for value in (True, -1, float('nan'), float('inf'), '1', None):
            with self.assertRaises(ValueError):
                observed('a', 2, 'a', value)

    def test_ending_phase_and_no_cross_line_history(self):
        self.assertEqual(self.model.gate, {tuple('OOO'), tuple('HJH')})
        self.assertEqual(Retirement(self.model.base, [line("OO", 1), line("O", 1)]).gate, set())
        other = Retirement(self.model.base, [line("OO", 0) + line("O", 3)])
        self.assertEqual(other.gate, {tuple("OOO")})

    def test_signal_lasts_one_issue(self):
        for status in (200, 409, None):
            stream = self.model.cursor()
            for i in range(3):
                self.assertEqual(stream.issue(i, 'O'), 63)
                stream.finish(i, status, i == 2)
            self.assertEqual(stream.issue(3, 'C'), 2)
            stream.finish(3, None)
            self.assertEqual(stream.issue(4, 'C'), 63)

    def test_fallback(self):
        past = tuple(('C', None) for _ in range(3))
        model = Retirement(ShortMemory(3, {(past, 'X'): 8}), [line('CCC', 0)])
        self.assertEqual(model.answer(past, 'X', True), 8)
        self.assertEqual(model.answer(past, 'X', False), 8)
        self.assertEqual(model.answer(past, 'R', True), 63)

    def test_bad_order_and_bad_flag_do_not_replace_history(self):
        stream = self.model.cursor()
        with self.assertRaises(ValueError):
            stream.finish(0, None)
        with self.assertRaises(ValueError):
            stream.issue(1, 'C')
        stream.issue(0, 'O')
        with self.assertRaises(ValueError):
            stream.issue(0, 'C')
        with self.assertRaises(ValueError):
            stream.finish(0, None, 1)
        with self.assertRaises(ValueError):
            stream.finish(1, None, True)
        stream.finish(0, None, False)
        self.assertEqual(stream.issue(1, 'C'), 63)

    def test_separate_lanes(self):
        a, b = self.model.cursor(), self.model.cursor()
        for i in range(3):
            for lane in (a, b):
                lane.issue(i, 'H' if i != 1 else 'J')
                lane.finish(i, None, lane is a)
        self.assertEqual(a.issue(3, 'D'), 2)
        self.assertEqual(b.issue(3, 'D'), 63)
