"""Causality, input profile and binding invariants for the two passive estimators."""
import unittest
from phase_response_order import (Call, End, Context, ALL, History, Model, PROFILE,
                                  admissible)
from phase_response_alignment import Aligned, AlignedModel, Sequence


class ResponseOrder(unittest.TestCase):
    def test_order_and_scale(self):
        one = Context((9, 4, 9, 5, 6), 'GET').inputs('POST')
        two = Context((90, 40, 90, 50, 60), 'GET').inputs('POST')
        self.assertEqual(one, two)
        self.assertEqual(one[0], ((3, 0, 3, 1, 2), (2, 0, 1), (0, 1)))
        self.assertEqual(one[1], ((0, 1),))
        self.assertEqual(one[2][1], (0, 1, 2, 0, 1))

    def test_duplicates_and_verb_change(self):
        a = Context().append('GET', 8).append('POST', 8)
        b = Sequence().append('GET', 8).append('POST', 8)
        self.assertEqual(a.sizes, (8,))
        self.assertIs(b.append('POST', 8), b)
        self.assertEqual(b.inputs('GET')[1], ((0, 1, 0, 0, 0),))
        self.assertEqual(b.append('GET', None).inputs('GET'), ((), (), ()))
        self.assertEqual(a.append('POST', None).inputs('GET'), ((), ((1, 0),), ()))

    def test_rank_and_local_equality_differ(self):
        a, b = [Sequence(((0, x), (1, y), (0, x))).inputs('POST')
                for x, y in ((12, 4), (4, 12))]
        self.assertEqual(a[0], b[0])
        self.assertNotEqual(a[1], b[1])
        self.assertEqual(a[2], b[2])
        self.assertEqual(a[2][-1][-2:], (0, 1))

    def test_simultaneous_inputs_and_rotation(self):
        for obj in (History(), Aligned()):
            obj.begin(1, (Call('one', 'a', 'GET'),), complete=True)
            self.assertTrue(obj.finish((End('one', 'a', 1),)))
            calls = (Call('two', 'a', 'POST'), Call('three', 'a', 'POST'))
            first, second = obj.begin(2, calls, complete=True)
            self.assertEqual(first, second)
            self.assertFalse(first[0])
            self.assertTrue(obj.finish((End('two', 'a', 2), End('three', 'b', 3))))
            third, fresh = obj.begin(3, (Call('four', 'b', 'GET'),
                                         Call('five', 'c', 'GET')), complete=True)
            self.assertTrue(third[0])
            self.assertFalse(fresh[0])
            self.assertTrue(obj.finish((End('four', 'b', 2), End('five', 'c', 2))))
            self.assertIsNone(obj.begin(4, (Call('six', 'a', 'GET'),), complete=True))

    def test_gap_cannot_reopen(self):
        for obj in (History(), Aligned()):
            calls = (Call('r', 's', 'POST'),)
            self.assertIsNone(obj.begin(1, calls, complete=False))
            self.assertIsNone(obj.begin(2, calls, complete=True))
            self.assertFalse(obj.finish((End('r', 's', 1),)))

    def test_invalid_binding(self):
        for end in (End('other', 's', 1), End('r', 's', -1), End('r', 's', True)):
            obj = Aligned()
            obj.begin(1, (Call('r', 's', 'GET'),), complete=True)
            self.assertFalse(obj.finish((end,)))
            self.assertIsNone(obj.begin(2, (Call('x', 's', 'GET'),), complete=True))

    def test_never_join_two_live_keys(self):
        h = Aligned()
        h.begin(0, (Call('r', 'a', 'GET'), Call('u', 'b', 'POST')), complete=True)
        self.assertTrue(h.finish((End('r', 'a', 0), End('u', 'b', 7))))
        h.begin(1, (Call('v', 'a', 'GET'),), complete=True)
        self.assertFalse(h.finish((End('v', 'b', 4),)))

    def test_reject_duplicate_and_unclosed_group(self):
        for calls in ((Call('x','a','GET'), Call('x','b','POST')), ()):
            self.assertIsNone(Aligned().begin(1, calls, complete=True))
        h = Aligned()
        calls = (Call('a','s','GET'),)
        h.begin(1, calls, complete=True)
        self.assertIsNone(h.begin(2, calls, complete=True))

    def test_coverage_and_bad_mask(self):
        for bad in (0, 64, -1, True, None):
            self.assertEqual(admissible(bad, calibrated=True, complete=True).phases, ALL)
        for mask in range(1, 64):
            self.assertEqual(admissible(mask, calibrated=False, complete=True).phases, ALL)
            self.assertEqual(admissible(mask, calibrated=True, complete=False).phases, ALL)
            self.assertEqual(admissible(mask, calibrated=True, complete=True).phases, mask)

    def test_each_phase_supported_without_forcing(self):
        for cls, seq in [(Model, Context()), (AlignedModel, Sequence())]:
            keys = seq.append('POST', 11).append('GET', 4).inputs('GET')
            for phase in range(6):
                cell = tuple(10*int(i==phase) for i in range(6))
                tables = [{v[0]:cell} for v in keys]
                model = cls(tables, (530000,)*3)
                tables[0].clear()
                out = model.query(keys, profile=PROFILE, complete=True)
                self.assertEqual([o.phases for o in out], [1<<phase]*3)
                for source, complete in [('flow',True), (PROFILE,False)]:
                    result = model.query(keys, profile=source, complete=complete)
                    self.assertTrue(all(o.phases==ALL and not o.counts for o in result))

    def test_minimum_and_ties(self):
        k = (1, 0, 1)
        with self.assertRaises(ValueError):
            AlignedModel([{k:(9,0,0,0,0,0)}, {}, {}], [500000]*3)
        model = AlignedModel([{k:(5,0,0,5,0,0)}, {}, {}], [500000]*3)
        out = model.query(((k,), (), ()), profile=PROFILE, complete=True)
        self.assertEqual([o.reason for o in out], ['ambiguous','unsupported','unsupported'])
        self.assertTrue(all(o.phases==ALL for o in out))
