import unittest

from phase_routine_language import (RoutineLanguage, protect, Call, Result,
                                    DESCRIBE, CATALOG, UNKNOWN, OPEN)


class RoutineTests(unittest.TestCase):
    def setUp(self):
        self.guard = RoutineLanguage()
        self.token = 0

    def step(self, t, kind, site=0, status=200, before='a', after=None, method=None):
        self.token += 1
        verb = method or ('POST' if kind == OPEN else 'GET')
        q = Call(str(self.token), before, verb, site, kind)
        answer = self.guard.begin(t, q)
        self.guard.close(Result(q.token, after or before, status, False))
        return answer

    def test_monitor(self):
        for i in range(12):
            self.assertTrue(self.step(2*i, DESCRIBE))
            if i:
                self.assertTrue(self.step(2*i+1, CATALOG, 1, 401))

    def test_sites(self):
        self.step(0, DESCRIBE)
        self.step(1, DESCRIBE)
        self.assertFalse(self.step(2, CATALOG))
        self.assertFalse(self.step(3, CATALOG, 1))

    def test_registration(self):
        self.assertFalse(self.step(0, OPEN, status=401))
        self.step(1, OPEN, after='b')
        for t in range(2, 6):
            self.assertTrue(self.step(t, CATALOG, before='b'))
        self.assertFalse(self.step(6, CATALOG, 1, before='b'))

    def test_key_and_status(self):
        self.step(0, OPEN)
        self.assertFalse(self.step(1, CATALOG))
        self.step(2, OPEN, before='c', after='d', status=401)
        self.assertFalse(self.step(3, CATALOG, before='d'))

    def test_unknown(self):
        self.step(0, UNKNOWN, status=None, method='POST')
        self.step(1, UNKNOWN, status=None, after='b', method='POST')
        self.assertTrue(self.step(2, UNKNOWN, before='b', status=None))

    def test_no_current_status(self):
        self.assertTrue(self.step(0, DESCRIBE, status=404))
        self.assertFalse(self.step(1, DESCRIBE))

    def test_tied_no_status(self):
        self.step(0, DESCRIBE, status=404)
        self.assertTrue(self.step(0, DESCRIBE))
        self.assertFalse(self.step(1, CATALOG, 1))

    def test_tied_opening_cannot_reveal_target(self):
        for status in (200, 401):
            self.setUp()
            self.step(0, OPEN, status=status, after='b' if status == 200 else 'a')
            self.assertTrue(self.step(0, CATALOG, before='b'))
            self.assertEqual(self.step(1, CATALOG, before='b'), status == 200)

    def test_two_distinct_lines(self):
        self.step(0, OPEN, after='b')
        self.step(0, DESCRIBE, 1, before='other')
        self.assertTrue(self.step(1, DESCRIBE, 1, before='other'))
        self.assertTrue(self.step(1, CATALOG, before='b'))
        self.assertFalse(self.step(2, CATALOG, 1, before='other'))

    def test_reuse(self):
        self.step(0, OPEN, after='b')
        with self.assertRaises(ValueError):
            self.step(1, DESCRIBE)

    def test_malformed(self):
        for at in (-1, True, 1.0):
            with self.assertRaises(ValueError):
                self.step(at, DESCRIBE)
        with self.assertRaises(ValueError):
            self.guard.close(Result('x', 'a', 200, False))

    def test_masks(self):
        self.assertEqual(protect(63, 2, True), (63, 3))
        self.assertEqual(protect(63, 8, False), (8, 8))
        for x in range(1, 64):
            self.assertEqual(protect(x, x, True), (x, x | 1))
            self.assertEqual(protect(x, x, False), (x, x))
        for args in [(3, 2, True), (1, 1, 1), (63, 4, True)]:
            with self.assertRaises(ValueError):
                protect(*args)
