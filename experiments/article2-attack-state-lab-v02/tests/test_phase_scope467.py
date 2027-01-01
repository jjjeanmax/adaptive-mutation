import unittest

from phase_admission466 import Reduced, compile_lag
from phase_inline466d import Blended, bind
from phase_request_graph402 import OPS
from phase_scope467 import Scoped, build, refine


TRAIN = [
    [('G', 200, 0), ('O', 401, 2), ('O', 200, 2), ('C', 200, 3)],
    [('G', 200, 1), ('C', 200, 1), ('O', 401, 2), ('O', 401, 2)],
    [('G', 200, 0), ('C', 200, 0), ('C', 200, 0), ('G', 200, 0)],
    [('H', 200, 4), ('J', 200, 4), ('R', 200, 5), ('C', 200, 0)],
]


class Scope(unittest.TestCase):
    def test_refine(self):
        self.assertEqual(refine('C', '/items'), 'L')
        for path in ('/items/alpha', '/items/beta'):
            self.assertEqual(refine('C', path), 'C')
        for path in (None, '', '/items/', '/items/..', '/items//x',
                     '/items/x?y', '/items/x%2Fy', '/items/x#y', '/items/ '):
            with self.assertRaises(ValueError):
                refine('C', path)
        for op in OPS - {'C'}:
            self.assertEqual(refine(op, None), op)
        with self.assertRaises(ValueError):
            refine('L', '/items')

    def test_reachable_ordinary_tables(self):
        # Compare every output and every possible supported return recursively.
        for direct, cls in [(False, Blended), (True, Reduced)]:
            old = compile_lag(TRAIN, cls(TRAIN), max_gap=0)
            first, count = build((iter(line) for line in TRAIN), direct=direct)
            self.assertEqual(count, len(old))
            stack = [(first, bind(old))]
            visited = set()
            while stack:
                new, expected = stack.pop()
                pair = id(new), id(expected)
                if pair in visited:
                    continue
                visited.add(pair)
                self.assertEqual(new['L'], (63, {}))
                for op in OPS:
                    mask, follow = new[op]
                    target, later = expected[op]
                    self.assertEqual(mask, target)
                    self.assertEqual(follow.keys(), later.keys())
                    stack.extend((follow[k], later[k]) for k in follow)
            self.assertEqual(len(visited), count)

    def test_no_default_or_current_status(self):
        for direct in (True, False):
            s = Scoped(build(TRAIN, direct=direct)[0])
            ticket, mask = s.accept('L')
            self.assertEqual(mask, 63)
            s.release(ticket, 200)
            self.assertIs(s.start, s.row)
            first, _ = build([[('L', 200, 3)], [('L', 400, 2)], [('C', 200, 0)]],
                             direct=direct)
            for code in (200, 400):
                watcher = Scoped(first)
                ticket, mask = watcher.accept('L')
                self.assertEqual(mask, (1 << 3) | (1 << 2))
                watcher.release(ticket, code)
            self.assertEqual(Scoped(first).accept('C')[1], 1)

    def test_ticket_and_missing_status(self):
        first, _ = build([[('L', 200, 1)]])
        a, b = Scoped(first), Scoped(first)
        ticket, mask = a.accept('L')
        self.assertEqual(mask, 2)
        other, _ = b.accept('L')
        for fn, args in [(a.accept, ('L',)), (a.close, ()), (a.release, (other, 200)),
                         (a.release, (ticket, False))]:
            with self.assertRaises(ValueError):
                fn(*args)
        a.release(ticket, None)
        token, mask = a.accept('L')
        self.assertEqual(mask, 63)
        a.release(token, 200)
        a.close()
        with self.assertRaises(ValueError):
            a.accept('L')
        b.release(other, 200)
        self.assertEqual(b.accept('L')[1], 2)

    def test_input_validation(self):
        for bad in ([], [[('L', None, 1)]], [[('C', 200, 6)]], [[('?', 200, 2)]]):
            with self.assertRaises(ValueError):
                build(bad)
        with self.assertRaises(ValueError):
            build(TRAIN, direct=1)
        with self.assertRaises(ValueError):
            Scoped(build(TRAIN)[0]).accept('?')


if __name__ == '__main__':
    unittest.main()
