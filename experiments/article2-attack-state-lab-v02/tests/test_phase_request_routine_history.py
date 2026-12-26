import unittest

from phase_request_routine_history import (
    ALL, ROUTINE, CROSS, Window, Support, ConditionalStream, compare, fit, window,
)
from phase_request_history import LIMIT
from test_phase_request_prepared_stream import create
from test_phase_request_streaming import run


class TestHistory(unittest.TestCase):
    def setUp(self):
        self.k = window('POST', 4, (('GET', 200, 3), ('GET', 200, 3)))
        self.clean = [(self.k, 4, i % 3) for i in range(10)]
        self.confirm = [(self.k, 4, 'x')]

    def test_equalities_only(self):
        self.assertEqual(self.k, window('POST', 2, (('GET', 200, 1), ('GET', 200, 1))))
        self.assertNotEqual(self.k, window('POST', 2, (('GET', 200, 1), ('GET', 200, 0))))
        self.assertNotEqual(self.k, window('POST', 3, (('GET', 200, 3), ('GET', 200, 3))))
        self.assertNotEqual(self.k, window('POST', 4, (('GET', 201, 3), ('GET', 200, 3))))
        self.assertIsNone(window('POST', 1, ()))
        self.assertEqual(window('POST', 2, (('GET', 200, 1),) * 6),
                         window('POST', 2, (('GET', 200, 2),) + (('GET', 200, 1),) * 6))

    def test_stages(self):
        self.assertEqual(compare(16, self.k, {}).conditional, 16)
        self.assertEqual(compare(16, self.k, {}).always, 17)
        a = fit(self.clean, self.confirm, [self.k] * 30)
        self.assertEqual(a[self.k], Support(16, 16, True, 10, 3))
        self.assertEqual(compare(16, self.k, a)[:5], (16, 17, 16, 17, 17))
        self.assertEqual(compare(17, self.k, a).consensus, 17)
        self.assertEqual(compare(16, None, a).conditional, 16)
        b = fit(self.clean, [(self.k, 0, 'v')], [])
        self.assertEqual(compare(16, self.k, b).archived, 17)
        with self.assertRaises(TypeError):
            a[self.k] = b[self.k]
        with self.assertRaises(ValueError):
            fit([(self.k, False, 'x')], [], [])

    def test_thresholds(self):
        table = fit(self.clean, self.confirm, [])
        self.assertEqual(compare(49, self.k, table).consensus, CROSS)
        zero = fit([(self.k, 0, i % 3) for i in range(10)], [(self.k, 0, 'y')], [])
        self.assertEqual(compare(49, self.k, zero).consensus, ROUTINE)
        self.assertEqual(compare(16, self.k, zero).consensus, 17)
        self.assertEqual(compare(32, self.k, zero).consensus, 32)
        for t in (fit(self.clean[:-1], self.confirm, []),
                  fit(self.clean, [], []), fit(self.clean[:2]*8, self.confirm, [])):
            self.assertEqual(compare(49, self.k, t).consensus, 49)
        g = Window('GET', self.k.steps, 1)
        self.assertEqual(compare(49, g, {g:table[self.k]}).consensus, 49)

    def test_primary_never_discards_truth(self):
        for evidence in (0, 1, 16, 17, 63):
            r = {self.k:Support(evidence, evidence, False, 10, 3)}
            for mask in range(1, ALL+1):
                ans = compare(mask, self.k, r)
                for other in (ans.conditional, ans.archived, ans.always):
                    self.assertEqual(other & mask, mask)
                if not mask & CROSS:
                    self.assertEqual(ans.conditional, mask)
                self.assertFalse(ans.conditional & ~(mask | ROUTINE))
        for bad in (False, None, 0, 64):
            self.assertEqual(compare(bad, self.k, {}).conditional, ALL)


class StreamTests(unittest.TestCase):
    def make(self):
        key = window('GET', 0, (('GET', 403, 0),))
        return create(impl=lambda *args: ConditionalStream(*args, table={key:Support(1)}))

    def test_strict_at_start(self):
        for fault in ('ok', 'tie', 'later', 'foreign', 'mismatch', 'duplicate', 'gap', 'absent'):
            stream = self.make()
            _, (event,) = run(stream, 10, 'a', target=('c',))
            if fault in ('tie', 'later'):
                event = event._replace(arrived=200 + int(fault=='later'))
            if fault=='foreign':
                event = event._replace(scope=('other','task',1))
            if fault=='mismatch':
                event = event._replace(code=200)
            if fault!='absent':
                stream.receipt(event, verified=True)
            if fault=='duplicate':
                stream.receipt(event, verified=True)
            run(stream, LIMIT+11 if fault=='gap' else 20, 'c')
            self.assertEqual(stream.comparisons[0].support, int(fault=='ok'), fault)

    def test_no_neighbor_or_tied_reuse(self):
        for lanes, support in ((('a','b'), (1,0)), (('a','a'), (0,0))):
            stream = self.make()
            _, (event,) = run(stream, 10, 'a')
            stream.receipt(event, verified=True)
            run(stream, 20, *lanes)
            self.assertEqual(tuple(x.support for x in stream.comparisons), support)

    def test_invalid_does_not_repeat_last_answer(self):
        s = self.make()
        run(s, 10, 'k')
        self.assertEqual(s.issue(15, {}, trusted=True)[0].phases, ALL)
        self.assertEqual(s.comparisons, ())


if __name__ == '__main__':
    unittest.main()
