"""Tests of attribution only. No relation between pseudonyms and attack states."""
import itertools
import unittest

from phase_binding import Correlator


LANES = ('left', 'right')


class TraceTests(unittest.TestCase):
    def test_strict_prefix_forced_owner_and_retirement(self):
        c = Correlator(LANES)
        c.feed(10, [(9, 0, None, 200)], complete=True)
        self.assertEqual(c.get(0).reason, 'pending')
        self.assertEqual(c.get(1).reason, 'not_visible')
        c.feed(11, [(10, 1, None, 202)], complete=True)
        self.assertEqual(c.get(1).candidates, LANES)
        c.feed(12, [(11, None, 'left', 202)], complete=True)
        self.assertEqual(c.get(0), (('right',), 'unique', 11))
        self.assertEqual(c.get(1), (('left',), 'unique', 11))
        c.forget(0)
        c.feed(21, [(20, None, 'right', 200)], complete=True, final=True)
        self.assertEqual(c.get(0).reason, 'retired')
        with self.assertRaises(ValueError):
            c.feed(22, [], complete=True)

    def test_same_status_never_breaks_tie(self):
        c = Correlator(LANES)
        c.feed(10, [(1, 0, None, 200), (2, 1, None, 200), (4, None, 'left', 200),
                    (7, None, 'right', 200), (8, 2, None, 200),
                    (9, None, 'right', 200)], complete=True, final=True)
        for k in (0, 1):
            self.assertEqual(c.get(k), (LANES, 'ambiguous', None))
        self.assertEqual(c.get(2).candidates, ('right',))

    def test_no_journal_revokes_prior_matches(self):
        c = Correlator(LANES)
        c.feed(5, [(1, 0, None, 200), (2, None, 'left', 200)], complete=True)
        self.assertEqual(c.get(0).reason, 'unique')
        c.feed(6, [], complete=False)
        self.assertEqual(c.get(0), (LANES, 'missing_source', None))
        with self.assertRaises(ValueError):
            c.feed(8, [], complete=True)

    def test_late_row_gap_malformed_status_and_tie(self):
        for row in [(1, 1, None, 200), (3, 2, None, 200), (4, 1, None, 99),
                    (2, None, 'right', 200), (3, None, 'other', 200),
                    (3, None, 'left', 201), (3, True, None, 200), (4, 1, 'right', 200)]:
            c = Correlator(LANES)
            c.feed(3, [(2, 0, None, 200)], complete=True)
            c.feed(5, [row], complete=True)
            self.assertEqual(c.get(0).reason, 'conflict')
        c = Correlator(LANES)
        c.feed(6, [(2, 0, None, 200), (2, None, 'right', 200)], complete=True)
        self.assertEqual(c.invalid, 'conflict')

    def test_impossible_third_or_open_final(self):
        c = Correlator(LANES)
        c.feed(10, [(i, i, None, 200) for i in range(3)], complete=True)
        self.assertEqual(c.invalid, 'conflict')
        c = Correlator(LANES)
        c.feed(2, [(0, 0, None, 200)], complete=True, final=True)
        self.assertEqual(c.get(0).reason, 'incomplete_end')

    def test_invalid_args_and_broken_source(self):
        for bad in [('a', 'a'), ('', 'b'), (1, 'b'), ('x',), ['x', 'y']]:
            with self.assertRaises(ValueError):
                Correlator(bad)
        c = Correlator(LANES)
        for f in (c.get, c.forget):
            with self.assertRaises(ValueError):
                f(False)
        def broken():
            yield 1, 0, None, 200
            yield 2, None, 'left', 200
            raise OSError('stopped')
        with self.assertRaises(OSError):
            c.feed(5, broken(), complete=True)
        self.assertEqual(c.get(0).reason, 'missing_source')
        c = Correlator(LANES)
        with self.assertRaises(ValueError):
            c.feed(0, [], complete=1)
        self.assertEqual(c.invalid, 'invalid_input')

    def test_prefixes_against_all_assignments_and_renamings(self):
        # Exhaust all 6**5 five-record journals. The oracle enumerates caller
        # sequences without merging paths, including empty and invalid prefixes.
        for lanes in (LANES, ('z9', 'a0')):
            for seq in itertools.product(range(6), repeat=5):
                c = Correlator(lanes)
                paths = [({}, ())]
                proven = {}
                count = 0
                for t, token in enumerate(seq):
                    code = 200 + token % 2
                    event = count if token < 2 else None
                    lane = None if token < 2 else lanes[token//2 - 1]
                    candidates = []
                    for occupied, history in paths:
                        if lane is None:
                            for owner in lanes:
                                if owner not in occupied:
                                    candidates.append(({**occupied, owner:code}, history+(owner,)))
                        elif occupied.get(lane)==code:
                            rest = occupied.copy()
                            del rest[lane]
                            candidates.append((rest,history))
                    paths = candidates
                    count += lane is None
                    c.feed(t+1, [(t,event,lane,code)], complete=True)
                    if not paths:
                        self.assertEqual(c.invalid, 'conflict')
                        break
                    self.assertIsNone(c.invalid)
                    for k in range(count):
                        possible = {h[k] for _,h in paths}
                        self.assertEqual(set(c.get(k).candidates), possible)
                        if len(possible)==1:
                            proven.setdefault(k,t)
                        self.assertEqual(c.get(k).evidence_at, proven.get(k))
