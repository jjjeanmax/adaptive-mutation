import unittest

from phase_lane_target448 import Trace, Forest, masks, DEPTH, OPS


class Test448(unittest.TestCase):
    def test_return_first(self):
        state = Trace()
        with self.assertRaises(ValueError):
            state.returned(0, 200)
        state.issue("C")
        with self.assertRaises(ValueError):
            state.returned(0, 200)
        with self.assertRaises(ValueError):
            state.issue("C")
        with self.assertRaises(ValueError):
            state.check_end()

    def test_unmatched(self):
        state = Trace()
        state.issue("C")
        state.registered(200)
        with self.assertRaises(ValueError):
            state.returned(1, 401)

    def test_no_current_code(self):
        states = [Trace(), Trace()]
        self.assertEqual(*(s.issue("C") for s in states))
        states[0].registered(401)
        states[1].registered(200)
        self.assertEqual(*(s.issue("G") for s in states))

    def test_ambiguity_is_preserved(self):
        state = Trace()
        for op in "GC":
            state.issue(op)
            state.registered(200)
        with self.assertRaises(ValueError):
            state.issue("G")
        state.returned(0, 200)
        self.assertEqual(state.history[0][0][0].bit_count(), 2)
        first = state.history[0]
        self.assertIsNone(state.issue("D")[1])
        state.registered(401)
        state.returned(1, 200)
        self.assertEqual(state.history[0], first)
        state.returned(0, 401)
        state.check_end()

    def test_codes_and_loss(self):
        for code, size in [(200, 1), (None, 2)]:
            s = Trace()
            for op, c in zip("DO", (code, 401)):
                s.issue(op)
                s.registered(c)
            s.returned(0, 401)
            self.assertEqual(s.history[0][0][0].bit_count(), size)
            s.returned(1, code)
            s.check_end()

    def test_depth(self):
        a, b = Trace(), Trace()
        for op in OPS:
            x, y = a.issue(op), b.issue(op)
            self.assertEqual(x, y[::-1])
            for lane, s in enumerate((a, b)):
                s.registered(None)
                s.returned(lane, None)
        self.assertEqual(len(a.history[0]), DEPTH)
        self.assertEqual(a.history[0], b.history[1])

    def test_mass(self):
        self.assertEqual(masks([.5, .5, 0, 0, 0, 0]), (3, 3))
        self.assertEqual(masks([.9, .05, .05, 0, 0, 0]), (1, 7))
        self.assertEqual(masks([.95, .05, 0, 0, 0, 0]), (1, 1))
        with self.assertRaises(ValueError):
            masks([0]*6)

    def test_invalid_forest_shape(self):
        with self.assertRaises(ValueError):
            Forest.issue(None, [1])
