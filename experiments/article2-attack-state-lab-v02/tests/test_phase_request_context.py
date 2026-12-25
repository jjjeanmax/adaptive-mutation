"""Causality, local identifiers and abstention for passive per-response estimates."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phase_request_context import EventEstimator, MS, Prefix, Reading, decide


FIRST = Reading(0, 7, 42, 'GET', 200)
CUTS = (500000,) * 6
UNKNOWN = ((2, -1), (6, -1)) * 3
BASE = ((0, 900000), (5, 800000)) * 3


def weights():
    w = {head: [[] for _ in range(9)] for head in ('line', 'phase')}
    w['line'][0].append(((0,), [9, 1]))
    w['phase'][0].append(((0,), [2, 0, 0, 0, 0, 8]))
    return w


def feed(rows):
    p = Prefix()
    return [p.update(row, complete=True) for row in rows]


class ObservationTests(unittest.TestCase):
    def test_only_equality_and_relative_time_matter(self):
        rows = [FIRST, Reading(MS, 7, 3, 'POST', 401),
                Reading(2*MS, 11, 42, 'GET', 500), FIRST._replace(at=3*MS)]
        renamed = [r._replace(service=12-r.service, resource=45-r.resource,
                              at=r.at+10**21) for r in rows]
        original = feed(rows)
        self.assertEqual(original, feed(renamed))
        self.assertEqual(original[0][5], (0, (), False, 4))
        self.assertEqual(original[-1][5], (0, ((2, 0), (4, 1), (0, 2)), True, 0))
        self.assertEqual(original[-1][6], (0, (0, 1, 0, 1)))

    def test_repeated_resource_requires_same_service(self):
        other = FIRST._replace(at=MS, service=8)
        self.assertEqual(feed([FIRST, other])[-1][5], (0, ((0, 0),), False, 0))

    def test_recent_order_is_strictly_younger_than_25_ms_and_capped_at_four(self):
        rows = [FIRST._replace(at=i*MS, status=status)
                for i, status in enumerate((403, 200, 201, 403, 503, 200))]
        self.assertEqual(feed(rows)[-1][2], (0, (2, 1, 0, 0)))
        for age, order in [(25*MS-1, (0,)), (25*MS, ())]:
            self.assertEqual(feed([FIRST, FIRST._replace(at=age)])[-1][2], (0, order))

    def test_gap_bins_and_expiry_without_refresh_by_another_object(self):
        for index, edge in enumerate((2, 10, 25, 90)):
            for delta in (-1, 0):
                last = feed([FIRST, FIRST._replace(at=edge*MS+delta)])[-1]
                self.assertEqual(last[5][-1], index + (delta == 0))
        other = FIRST._replace(at=599*MS, resource=43)
        for age, repeat in [(600*MS, True), (600*MS+1, False)]:
            last = feed([FIRST, other, FIRST._replace(at=age)])[-1]
            self.assertIs(last[5][2], repeat)

    def test_retention_capacity_checked_after_expiry(self):
        rows = [FIRST._replace(at=i) for i in range(512)]
        self.assertTrue(all(feed(rows)))
        self.assertIsNone(feed(rows + [FIRST._replace(at=600*MS)])[-1])
        self.assertIsNotNone(feed(rows + [FIRST._replace(at=600*MS+1)])[-1])


class RequestContextTests(unittest.TestCase):
    def test_known_loss_and_invalid_inputs_require_new_scope(self):
        for bad, complete in [(FIRST._replace(at=2), False), (FIRST._replace(at=2), 1),
                              (FIRST._replace(at=1), True), (FIRST, True),
                              (FIRST._replace(at=2, resource=True), True),
                              (FIRST._replace(at=2, service=-1), True),
                              (FIRST._replace(at=2, status=600), True),
                              (FIRST._replace(at=2, method='OTHER'), True)]:
            with self.subTest(bad=bad, complete=complete):
                e = EventEstimator(weights())
                self.assertEqual(e.update(FIRST._replace(at=1), complete=True, cutoffs=CUTS), BASE)
                self.assertEqual(e.update(bad, complete=complete, cutoffs=CUTS), UNKNOWN)
                self.assertEqual(e.update(FIRST._replace(at=3), complete=True, cutoffs=CUTS), UNKNOWN)
                e.reset()
                self.assertEqual(e.update(FIRST, complete=True, cutoffs=CUTS), BASE)

    def test_unseen_event_does_not_inherit_previous_estimate(self):
        e = EventEstimator(weights())
        self.assertEqual(e.update(FIRST, complete=True, cutoffs=CUTS), BASE)
        new = FIRST._replace(at=1, method='POST')
        self.assertEqual(e.update(new, complete=True, cutoffs=CUTS), UNKNOWN)

    def test_support_ties_integer_thresholds_and_disabled_output(self):
        self.assertEqual(decide((0, 9), 2, 0), (2, -1))
        self.assertEqual(decide((5, 5), 2, 500000), (2, 500000))
        self.assertEqual(decide((8, 4), 2, 666666), (0, 666666))
        self.assertEqual(decide((8, 4), 2, 666667), (2, 666666))
        self.assertEqual(decide((10, 0), 2, 1000001), (2, 1000000))

    def test_fallback_only_for_insufficient_support(self):
        w = weights()
        w['line'][5].append(((0, (), False, 4), [0, 9]))
        w['line'][4].append(((0, (), False), [5, 5]))
        w['phase'][8].append(((0, (0, 0, 0, 0), (), False), [0, 0, 0, 6, 4, 0]))
        e = EventEstimator(w)
        out = e.update(FIRST, complete=True, cutoffs=CUTS[:5]+(600001,))
        self.assertEqual(out, BASE[:4] + ((2, 500000), (6, 600000)))
        e.reset()
        self.assertEqual(e.update(FIRST, complete=True, cutoffs=CUTS)[-1], (3, 600000))

    def test_isolated_instances_and_frozen_counts(self):
        w = weights()
        w['line'][2].append(((0, (0,)), [0, 10]))
        a, b = EventEstimator(w), EventEstimator(w)
        w['line'][0][0][1][:] = [0, 10]
        self.assertEqual(a.update(FIRST, complete=True, cutoffs=CUTS), BASE)
        next_row = FIRST._replace(at=1)
        repeat = a.update(next_row, complete=True, cutoffs=CUTS)
        self.assertEqual(repeat, BASE[:2] + ((1, 1000000), BASE[1]) * 2)
        self.assertEqual(b.update(next_row, complete=True, cutoffs=CUTS), BASE)
        a.reset()
        self.assertEqual(a.update(next_row, complete=True, cutoffs=CUTS), BASE)

    def test_invalid_cutoffs_do_not_advance_the_prefix(self):
        e = EventEstimator(weights())
        for cuts in [CUTS[:-1], CUTS[:-1]+(True,), CUTS[:-1]+(1000002,), CUTS[:-1]+(-1,)]:
            with self.assertRaises(ValueError):
                e.update(FIRST, complete=True, cutoffs=cuts)
        self.assertEqual(e.update(FIRST, complete=True, cutoffs=CUTS), BASE)

    def test_duplicate_or_invalid_cells_are_rejected(self):
        for key, counts in [((0,), [8, 2]), ((1,), [10]), ((1,), [10, -1]), ((1,), [True, 9])]:
            w = weights()
            w['line'][0].append((key, counts))
            with self.assertRaises(ValueError):
                EventEstimator(w)
