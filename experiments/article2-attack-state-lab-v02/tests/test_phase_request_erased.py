import unittest
from collections import Counter
from itertools import product

from phase_request_erased import (ANY, Boundary, Stream, _constraints, _gap,
                                  _trim, m)


class RequestGaps(unittest.TestCase):
    def test_exact_capacity_all_permutations_and_prefixes(self):
        for size in (1, 2, 3, 4):
            words = list(product((0, 3, 5, 6), repeat=size))
            cols = [[sum(1 << j for j, w in enumerate(words) if w[i] == sym)
                     for sym in range(7)] for i in range(size)]
            for a in range(size+1):
                for b in range(size-a+1):
                    counts = {3:a, 5:b, 6:size-a-b}
                    totals = [(op, ok, n) for (op, ok), n in
                              zip([('G', True), ('D', True), ('C', False)], counts.values()) if n]
                    gap, = _gap(size, totals)
                    self.assertEqual(_gap(size, list(reversed(totals))), (gap,))
                    rows = (1 << len(words))-1
                    for k, bits in enumerate(_constraints([None]+cols, 1, gap), 1):
                        rows &= bits
                        expected = sum(1 << j for j, w in enumerate(words)
                                       if Counter(w[:k]) <= Counter(counts))
                        self.assertEqual(rows, expected)

    def test_neither_start_nor_end_is_an_erased_request(self):
        self.assertEqual(ANY, m.symbols(m.GET, None) | m.symbols(m.POST, None))
        self.assertFalse(ANY & m.START)
        self.assertEqual(_gap(10**8, None), (ANY,)*32)
        h = tuple(_trim((ANY,)*31 + _gap(4, [('D', True, 3), ('G', False, 1)])
                        + (m.START,)))
        self.assertEqual(h[-1].width, 1)
        self.assertEqual(sum(v for _, v in h[-1].counts), 4)

    def test_multiplicity_and_order(self):
        a = [('D',200,0), ('G',200,0), ('D',200,0), ('C',200,0)]
        b = [('G',200,3), ('D',200,3), ('G',200,3), ('C',200,3)]
        model = Boundary([a]*8+[b]*8, [a]*8+[b]*8)
        self.assertEqual(Stream(model).issue(3, 'GET', 'C'), 9)
        for d, wanted in [(2, 1), (1, 8)]:
            summary = [('G', True, 3-d), ('D', True, d)]
            self.assertEqual(Stream(model).issue(3, 'GET', 'C', totals=summary), wanted)

    def test_respect_rare_sources(self):
        background = [[('R', 200, 1), ('C', 200, 3)]] * 65
        short = [('G', 200, 1), ('C', 200, 0)]
        for extra, wanted in [([short]*2, 9), ([short*2], 8)]:
            # Keep all examples in one cohort so the minority is not
            # already protected as the other cohort's leader.
            stream = Stream(Boundary(background+extra, []))
            self.assertEqual(stream.issue(1, 'GET', 'C', totals=[('G', True, 1)]), wanted)

    def test_partial_inputs_no_gap_are_identical(self):
        a = [('D',200,0), ('O',400,2), ('C',200,3), ('R',404,4)]*20
        b = [('G',200,1), ('H',200,4), ('C',200,5), ('R',404,5)]*20
        model = Boundary([a], [b])
        row, expected = Stream(model), model.stream()
        for k, (op, status, _) in enumerate(a):
            method = 'POST' if op == 'O' else 'GET'
            visible = op if k % 5 else None
            self.assertEqual(row.issue(k, method, visible), expected.issue(method, visible)[1])
            for s in (row, expected):
                s.finish(status if k % 3 else None, confirmed=m.choices(method, op))

    def test_reject_bad_evidence_without_advancing(self):
        s = Stream(Boundary([], []))
        for n, totals in [(False, None), (-1, None), (0, []), (1, []),
                          (2, [('G', True, 1)]*2), (1, [('G', True, True)]),
                          (1, [('G', 1, 1)]), (1, [('D', True, 2)])]:
            with self.assertRaises(ValueError):
                s.issue(n, 'GET', 'D', totals=totals)
        with self.assertRaises(ValueError):
            s.finish(200)
        self.assertEqual(s.issue(0, 'GET', 'D'), 63)
        with self.assertRaises(ValueError):
            s.issue(1, 'GET', 'G')
        with self.assertRaises(ValueError):
            s.finish(200, confirmed=m.POST)
        with self.assertRaises(ValueError):
            s.finish(800)
        s.finish(200)
        with self.assertRaises(ValueError):
            s.issue(0, 'GET', 'D')
        self.assertEqual(s.issue(1, 'GET', 'G'), 63)

    def test_separate_intervals_and_cutoff(self):
        a = [('D',200,0), ('G',200,0), ('R',200,0), ('C',200,0)]
        b = [('R',200,3), ('G',200,3), ('D',200,3), ('C',200,3)]
        model = Boundary([a]*14, [b]*14)
        s = Stream(model)
        s.issue(1, 'GET', 'G', totals=[('D', True, 1)])
        s.finish(200)
        self.assertEqual(s.issue(3, 'GET', 'C', totals=[('R', True, 1)]), 1)
        s.finish(200)
        s.issue(10**6+4, 'GET', 'C', totals=[('D', True, 10**6)])
        for k in range(1, 37):
            s.finish(200)
            s.issue(10**6+4+k, 'GET', 'C')
        self.assertEqual(len(s._history), m.DEPTH)
