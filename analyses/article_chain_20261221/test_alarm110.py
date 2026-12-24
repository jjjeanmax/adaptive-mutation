"""Synthetic tests of the first warning, consumption and neighbour timing."""
from collections import Counter
from decimal import Decimal
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import alarm110 as m


class AlarmTests(unittest.TestCase):
    def test_requests_and_deliveries_are_different(self):
        answers = [(2, 1), (2, 1), (2, 1), (3, 0)]
        self.assertEqual(m.runs(answers), [[0, 1, 2]])
        spans, why = m.packet_spans(answers, [200000001,250000001,300000001,350000001])
        self.assertEqual(why[0], "same_packet")
        self.assertEqual(m.active_updates(spans, True), [1])
        self.assertEqual(m.episodes(spans), [[300000001,350000001,2,1]])

    def test_unknown_older_and_horizon(self):
        answers = [(2, 1), (1, 6), (3, 2), (3, 3)]
        spans, why = m.packet_spans(answers, [200000001,250000001,300000001,m.STOP])
        self.assertEqual(why, {1:"held", 0:"older", 2:"outside", 3:"outside"})
        self.assertEqual(m.episodes(spans), [])
        self.assertEqual(spans[0][1], 500000000)

    def test_switch_and_expiry_gap(self):
        spans = [(100, 120, 0, 1), (120, 140, 1, 2), (140, 149, 2, 2),
                 (150, 152, 3, 2), (152, 155, 4, 6), (155, 160, 5, 1)]
        self.assertEqual(m.active_updates(spans, False), [3, 1, 1])
        self.assertEqual(m.active_updates(spans, True), [1, 2, 1, 1])
        self.assertEqual(m.episodes(spans)[0], [100, 149, 0, 1])
        self.assertEqual(m.episodes(spans, same=True)[0], [100, 120, 0, 1])

    def test_packets_can_be_separated_by_empty_ticks(self):
        spans = [(100, 120, 0, 1), (120, 140, 1, 1), (140, 149, 2, 1)]
        ticks = [(0, 1), (2, 1), (3, 1)]
        self.assertEqual(m.active_updates(spans, True), [3])
        self.assertEqual(m.active_updates(spans, True, ticks), [1, 2])

    def test_neighbour_boundary(self):
        c = Counter()
        m.persistence(c, [(100, 120, 0, 1), (130, 170, 1, 2)],
                      [0, 100, 120, 130, Decimal("130.25"), 150, 170], [0,1,3,2,3,4,0])
        self.assertEqual(c["crossed"], 1)
        self.assertEqual(c["crossed_from_match"], 1)
        self.assertEqual(c["transitions_inside"], 2)
        self.assertEqual(c["after_first_change_ns"], Decimal("39.75"))

    def test_first_warning_versus_any_series(self):
        answers = [(0, 3), (2, 6), (2, 4), (3, 4), (4, 2)]
        groups = m.runs(answers)
        self.assertEqual(groups, [[0], [2,3,4]])
        c = Counter()
        m.request_runs(c, groups, answers, [0, 315000000], [4, 2])
        self.assertEqual(c["at_least_3"], 1)
        self.assertEqual(c["same_initial_3"], 0)
        self.assertEqual(c["next_interval_from_match"], 1)

    def test_exact_limits_and_neighbour_right_continuity(self):
        times = [200000010,250000010,300000010]
        rows = [(0,1),(1,0),(2,0)]
        baseline = ([(0,0),(1,0),(2,0)], {k:times for k in m.CLOCKS})
        controls = dict(shared=(rows,baseline[1]), split=baseline, conflict=baseline)
        c = Counter()
        m.raw(c, controls, [0], [0, 200000010], [1, 0], "total", {0:"held"})
        self.assertEqual(c["neighbour_request"], 1)
        self.assertEqual(c["neighbour_receipt"], 0)
        self.assertEqual(c["split_q0_conflict_q0"], 1)
        self.assertEqual(m.packet_spans([(0, 1)], [450000000])[1][0], "expired")


if __name__ == "__main__":
    unittest.main()
