import unittest

from phase_request_pregrant import Context, fit, m


def put(c, op, status=200, site=0):
    c.finish(op, status, method="POST" if op in ("O", "J", "H") else "GET", site=site)


class PregrantTest(unittest.TestCase):
    def test_denial_freezes_only_prior_events(self):
        for retries in range(1, 21):
            c = Context(known_start=True)
            put(c, "C", 403)
            put(c, "X", 404)
            put(c, "D")
            put(c, "O", 401)
            put(c, "C")
            for _ in range(retries-1):
                put(c, "O", 401)
            put(c, "O")
            self.assertEqual(c.snapshot.states, {7})
            self.assertTrue(c.snapshot.aligned(0))
            self.assertFalse(c.snapshot.aligned(1))
            put(c, "C")
            self.assertIsNone(c.snapshot)
            put(c, "O")
            self.assertFalse(c.snapshot.denied)
            self.assertEqual(c.snapshot.states, {0})

    def test_resets(self):
        for op in "CHJR":
            c = Context(known_start=True)
            put(c, "X", 503)
            put(c, op)
            put(c, "O", 401)
            put(c, "D")
            put(c, "O", 401, 1)
            put(c, "O")
            self.assertEqual(c.snapshot.states, {0})
            self.assertEqual(c.snapshot.consecutive, 1)
            self.assertFalse(c.snapshot.aligned(0))
            put(c, "G")
            self.assertIsNone(c.snapshot)

    def test_missing_data(self):
        c = Context(known_start=True)
        put(c, "C", 401)
        put(c, "X", 404)
        put(c, "D", None)
        put(c, "O", 401)
        put(c, "O")
        self.assertEqual(c.snapshot.states, {3, 7})
        table = {7: (1, 1, 8)}
        self.assertEqual(c.snapshot.predict(table), 9)
        self.assertEqual(c.snapshot.predict(table, union=False), 1)
        put(c, None, None)
        self.assertEqual(c.states, {0, 1, 2, 4})
        c.finish(None, None, method="POST")
        self.assertFalse(c.denied)

    def test_unknown_start_and_binding(self):
        c = Context()
        other = Context()
        put(c, "O", 401)
        put(c, "O")
        self.assertEqual(c.snapshot.predict({}), m.ALL)
        self.assertIsNone(other.snapshot)
        put(c, "O")
        self.assertTrue(c.snapshot.known)
        self.assertFalse(other.known)
        for status in (None, 503, False):
            with self.assertRaises(ValueError):
                put(c, "O", status)
        with self.assertRaises(ValueError):
            c.finish("C", 200, method="POST")

    def test_source_leaders_and_support(self):
        row = [("O", 401, 2), ("O", 200, 2)]
        a = row + [("C", 200, 0)]
        b = row + [("C", 404, 3)]
        self.assertEqual(fit([a]*11, [])[0][7][1], m.ALL)
        table, hist = fit([a]*20, [b])
        self.assertEqual(hist[7][1][0], [20, 0, 0, 0, 0, 0])
        self.assertEqual(table[7], (m.ALL, 9, m.ALL))
        self.assertEqual(table[0][2], 9)
