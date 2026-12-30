"""Independent product enumeration on small inputs; no training files needed."""
from itertools import product
from unittest import TestCase

import phase_request_paths as p
from phase_request_paths import m


class Table:
    @staticmethod
    def _lookup(group, row):
        if not row:
            return 63
        return 1 << (sum((k+1)*v for k, v in enumerate(row)) % 6)


def pairs(reader):
    expected = {}
    for (a, x), (b, y) in reader:
        rows = expected.setdefault((a, b), (set(), set()))
        rows[0].add(x)
        rows[1].add(y)
    return expected


def advance(reader, symbol, status, i):
    out = set()
    for x, y in reader:
        for older, other, left in ((x, y, True), (y, x, False)):
            if older[0]:
                continue
            h = ((i, symbol),) + older[1][:m.DEPTH-1]
            new = status or -1, h
            out.add((new, other) if left else (other, new))
    return out


class TestPaths(TestCase):
    def test_product(self):
        for outcomes in product((200, 401, None), repeat=4):
            for first, last in product((0, 1), repeat=2):
                paths = p.Paths(Table())
                full = {((0, p.START), (0, p.START))}
                for k, (op, st) in enumerate(zip("OGDC", outcomes)):
                    method = "POST" if op == "O" else "GET"
                    group = m.choices(method, op)
                    answer = paths.issue(k*5, method, op)
                    for i in (0, 1):
                        expected = 0
                        for row in full:
                            if not row[i][0]:
                                expected |= Table._lookup(group, tuple(z for _, z in row[i][1]))
                        self.assertEqual(expected or 63, answer.conditional(i)[2])
                    full = advance(full, m.symbols(group, st), st, k+1)
                    self.assertTrue(paths.finish(st))
                    self.assertEqual(paths.states, pairs(full))
                    if k % 2:
                        i = last if k == 3 else first
                        for t, j in enumerate((i, 1-i)):
                            code = outcomes[k-1+t] or 200
                            full = {((0, x[1]), y) if j == 0 else (x, (0, y[1]))
                                    for x, y in full if (x, y)[j][0] in (-1, code)}
                            self.assertTrue(paths.returned(k*5+t+1, j, code))
                            self.assertEqual(paths.states, pairs(full))

    def test_preserve_ambiguity_after_return(self):
        x = p.Paths(Table())
        x.issue(1, "POST", "O")
        x.finish(200)
        x.returned(2, 0, 200)
        x.issue(3, "GET", "G")
        x.finish(200)
        x.issue(4, "POST", "O")
        x.finish(200)
        x.returned(5, 0, 200)
        x.returned(6, 1, 200)
        answer = x.issue(7, "GET", "C")
        self.assertEqual(answer.ambiguity, 2)
        self.assertEqual(answer.left[4], answer.left[2] | 2)
        self.assertEqual(answer.right[4], answer.right[2])
        self.assertEqual(answer.left[0], Table._lookup(4, (p.O, m.START)))
        self.assertEqual(answer.left[1], 63)

    def test_stop(self):
        for status in (0, True, 600):
            x = p.Paths(Table())
            x.issue(1, "GET", "C")
            self.assertFalse(x.finish(status))
            self.assertEqual(x.issue(3, "GET", "C").unbound(), p.UNKNOWN)
        x = p.Paths(Table(), capacity=1)
        x.issue(1, "GET", "G")
        self.assertFalse(x.finish(200))
        self.assertEqual(x.reason, "capacity")
        for fail in (lambda x: x.returned(1, 1, 200),
                     lambda x: x.returned(2, 1, 401),
                     lambda x: x.returned(2, True, 200)):
            x = p.Paths(Table())
            x.issue(1, "POST", "O")
            x.finish(200)
            self.assertFalse(fail(x))
            self.assertEqual(x.issue(4, "GET", "C"), p.STOP)
        x = p.Paths(Table())
        self.assertEqual(x.issue(1, "POST", "G"), p.STOP)

    def test_single_track_no_pause_threshold(self):
        table = Table()
        x = p.Paths(table)
        past = (m.START,)
        for i in range(80):
            at = i*10**10
            a = x.issue(at, "GET", "C")
            self.assertEqual(a.left, (table._lookup(4, past),)*5)
            self.assertTrue(x.finish(None))
            self.assertTrue(x.returned(at+1, 0, 200))
            past = (m.symbols(4, None),) + past[:m.DEPTH-1]

    def test_only_compatible_prefixes(self):
        x = p.Paths(Table())
        x.issue(1, "GET", "C")
        x.finish(200)
        x.issue(2, "GET", "G")
        x.finish(401)
        self.assertTrue(x.returned(3, 0, 401))
        a = x.issue(4, "POST", "O")
        self.assertEqual(a.right, p.EMPTY)
        self.assertEqual(a.left, a.unbound())
        self.assertEqual(a.conditional(1), p.UNKNOWN)
        with self.assertRaises(ValueError):
            a.conditional(True)
