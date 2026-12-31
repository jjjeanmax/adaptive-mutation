import unittest

from phase_readiness_bounds import Cue, Readiness


def sample(s, start, delay, *, missing=False, close=True, opening=True,
           invalid=False, first=False, version=False):
    s.begin(start)
    s.request(start+1, "G")
    s.response(start+2, 200)
    s.request(start+3, "D")
    s.response(start+4, None if missing else 200)
    if not first:
        s.wait(start+5)
        s.resume(start+delay+3)
        s.request(start+delay+4, "X")
        s.response(start+delay+5, 409 if invalid else 404)
    s.request(start+delay+6, "G")
    s.response(start+delay+7, 200)
    if version:
        s.change_version()
    answer = s.wait(start+delay+8)
    s.resume(start+delay+10)
    if opening:
        s.request(start+delay+12, "O")
        s.response(start+delay+15, 401)
    if close:
        s.end(start+delay+16)
    return answer


class TestBounds(unittest.TestCase):
    def test_one_repeat_usable_only_later(self):
        s = Readiness()
        a = sample(s, 1, 2000)
        b = sample(s, 5000, 4000)
        self.assertEqual(a, Cue(2000, None))
        self.assertEqual(b, Cue(4000, 2002))
        self.assertTrue(b.due)
        self.assertEqual(b.alternatives, 5)
        self.assertIsNone(a.alternatives)

    def test_first_target_has_no_lower_bound(self):
        s = Readiness()
        sample(s, 1, 2000)
        self.assertIsNone(sample(s, 5000, 4000, first=True).lower)

    def test_guard_margin(self):
        self.assertFalse(Cue(2999, 2000).due)
        self.assertTrue(Cue(3000, 2000).due)

    def test_version_change(self):
        s = Readiness()
        sample(s, 1, 2000)
        s.change_version()
        self.assertFalse(sample(s, 5000, 4000).due)
        self.assertIsNone(sample(s, 10000, 7000, version=True))
        self.assertFalse(sample(s, 20000, 7000).due)

    def test_hidden_version_counterexample(self):
        s = Readiness()
        sample(s, 1, 2000)
        # With a new *unknown* minimum of 8000 the same prefix can continue.
        self.assertTrue(sample(s, 5000, 4000, opening=False).due)
        self.assertLess(4000, 8000)

    def test_invalid_prefix_does_not_train(self):
        for opts in (dict(missing=True), dict(invalid=True), dict(opening=False)):
            s = Readiness()
            sample(s, 1, 2000, **opts)
            self.assertFalse(sample(s, 5000, 4000).due)

    def test_unchanged_input_preserves_routine_option(self):
        for purpose in (0, 2):
            s = Readiness()
            sample(s, 1, 2000)
            a = sample(s, 5000, 4000)
            self.assertEqual(a.alternatives, 5)
            self.assertTrue(a.alternatives & (1 << purpose))

    def test_bad_order(self):
        s = Readiness()
        for f in (lambda: s.end(1), lambda: s.response(1, 200),
                  lambda: s.request(1, "G"), lambda: s.resume(1)):
            self.assertRaises(ValueError, f)
        s.begin(1)
        self.assertRaises(ValueError, s.wait, 1)
        self.assertRaises(ValueError, s.request, 2, "?")
        s.request(2, "G")
        self.assertRaises(ValueError, s.request, 3, "G")
        self.assertRaises(ValueError, s.wait, 3)
        self.assertRaises(ValueError, s.response, 4, True)

    def test_hypothesis_on_integer_grid(self):
        checked = 0
        for threshold in range(1000, 10001, 1000):
            for slack in range(0, 3001, 1000):
                for age in range(1000, 16001, 1000):
                    s = Readiness()
                    sample(s, 0, threshold + slack)
                    a = sample(s, 20000, age)
                    if a.due:
                        checked += 1
                        self.assertGreaterEqual(age, threshold)
        self.assertGreater(checked, 0)

    def test_exact_protocol_and_duplicate_directory(self):
        for duplicate in (True, False):
            s = Readiness()
            for base, step in [(0, 1000), (20000, 3000)]:
                s.begin(base)
                s.wait(base+1)
                s.resume(base+2)
                s.request(base+3, "G")
                s.response(base+4, 200)
                for j, op in enumerate("DCX"):
                    t = base+10+j*step
                    if j:
                        s.resume(t-1)
                    s.request(t, op)
                    s.response(t+1, 200 if j == 0 else 404)
                    if j != 2:
                        s.wait(t+2)
                s.request(t+2, "G")
                s.response(t+3, 200)
                if duplicate:
                    s.request(t+4, "G")
                    s.response(t+5, 200)
                cue = s.wait(t+6)
                if duplicate:
                    self.assertIsNone(cue)
                else:
                    self.assertEqual(cue.due, base != 0)
                s.resume(t+7)
                s.request(t+8, "O")
                s.response(t+9, 401)
                s.end(t+10)
