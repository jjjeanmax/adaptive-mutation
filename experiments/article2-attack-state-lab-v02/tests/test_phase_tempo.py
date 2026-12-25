"""Tests for causal timing, without network, estimator weights or archived data."""
import unittest
from phase_tempo import (MS, BASE, WIDTH, EMPTY, extend, describe, Tempo, choose)


def service(tick):
    return [dict(occurred_s=tick/20-.01, received_s=tick/20-.005, source='flow')]


def part(*ms):
    return dict(count=len(ms), tail=[[t*MS, 200] for t in ms][-4:])


def frame(tick, a, b):
    return dict(until=(50*tick-10)*MS, parts=[a, b])


class Timing(unittest.TestCase):
    def test_unknown_during_loss(self):
        state = Tempo()
        self.assertIsNone(state.cut(4, service(4), None, None, False))
        self.assertIsNotNone(state.cut(5, service(5), None, None, True))

    def test_age_stops_at_watermark(self):
        known = extend(EMPTY, part(100), [4], 190*MS)
        lost = extend(known, None, None, 240*MS)
        self.assertEqual(describe(lost, 240*MS)[0][:2], [1, 90])
        self.assertEqual(describe(lost, 391*MS)[0][1], -1)

    def test_overlap(self):
        first = extend(EMPTY, part(40, 100), [1, 2], 190*MS)
        second = extend(first, part(40, 100, 210), [1, 2, 4], 240*MS)
        self.assertEqual([v[-1] for v in second[2]], [1, 2, 4])
        self.assertRaises(ValueError, extend, first, part(40, 100, 210), [1, 5, 4], 240*MS)

    def test_reset_after_gap(self):
        first = extend(EMPTY, part(40), [2], 190*MS)
        second = extend(first, part(40, 191, 192, 193, 194, 195), [3]*4, 240*MS)
        self.assertEqual([v[0]//MS for v in second[2]], [192, 193, 194, 195])

    def test_bound_and_width(self):
        for p, d in ((part(190), [1]), (None, []), (part(120), [True]), (part(120), [21]),
                     (part(55), []), (part(60), [-1]), (part(1), None)):
            state = Tempo()
            self.assertIsNone(state.cut(4, service(4), frame(4, p, None), [d, None], True))
            self.assertIsNone(state.cut(5, service(5), None, None, True))
            self.assertFalse(state.valid)

    def test_swapping_lanes_and_masks(self):
        x, y = Tempo(), Tempo()
        for i, a, b, d, e in [(4, part(98), part(65, 122), [3], [2, 10]),
                               (5, part(98, 201), None, [3, 5], None),
                               (6, None, part(65, 122, 241), None, [2, 10, 4])]:
            u = x.cut(i, service(i), frame(i, a, b), [d, e], True)
            v = y.cut(i, service(i), frame(i, b, a), [e, d], True)
            self.assertEqual(len(u), WIDTH)
            self.assertEqual(u, v)

    def test_clock_has_no_duration_input(self):
        def vector(n):
            return Tempo().cut(4, service(4), frame(4, part(66), part(66)), [[n], [5]], True)
        a, b = vector(1), vector(10)
        self.assertEqual(a[:BASE], b[:BASE])
        self.assertNotEqual(a[BASE:], b[BASE:])

    def test_late_arrival(self):
        self.assertRaises(ValueError, Tempo().cut, 4, service(5), None, None, True)

    def test_ordinary_gate(self):
        self.assertEqual(choose((.94, .06, 0, 0, 0, 0), 1), 6)
        self.assertEqual(choose((.95, .05, 0, 0, 0, 0), 1), 0)
        self.assertEqual(choose((.82, .18, 0, 0, 0, 0), 1), 1)
        self.assertEqual(choose((), 0), 6)

    def test_all_phases(self):
        for i in range(6):
            p = tuple(int(i == k) for k in range(6))
            self.assertEqual(choose(p, 6), i)
