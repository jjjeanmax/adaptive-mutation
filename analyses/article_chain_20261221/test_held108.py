"""Synthetic tests with nanosecond boundaries for the held q5 audit."""
from collections import Counter
from decimal import Decimal
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import held108 as h


class HoldingTests(unittest.TestCase):
    def test_queue_and_two_clocks(self):
        raw = [[3, 80_000_000], [10, 20], [1, 2]]
        stamps = h.clocks(raw)
        self.assertEqual(stamps["parsed"], [200000003, 280000010, 300000001])
        self.assertEqual(stamps["total"], [280000000, 280000020, 300000002])
        with self.assertRaises(ValueError):
            h.clocks([[2, 1]])

    def test_packet_latest_uncertain_and_late_older(self):
        # Both delays are feasible: request 0 is answered at tick 6 and request 1 one tick earlier.
        times = [200000001, 250000001, 300000001]
        replies = [(2, 5), (1, 6), (2, 6)]
        self.assertEqual(h.latest(replies, times)[1], {1: "held", 2: "held", 0: "same_packet"})
        self.assertEqual(h.latest(replies, times, lane=0)[1], {0: "held"})
        self.assertEqual(h.latest(replies[:2], times)[1][0], "older")

    def test_in_flight_newer_reply_and_truth_change(self):
        # At 300 ms, ticks 5 and 6 have already been requested, but neither answer is available.
        answers = {"confirm": [(2, 5), (3, 6), (3, 3), (3, 2)],
                   "repeated": [(2, 6), (3, 6), (3, 3), (3, 2)]}
        stamps = [200000001, 250000001, 300000001, 350000001]
        labels = [0, 300000001, Decimal("310000001.25"), 350000001]
        counts = Counter()
        h.inspect(answers, {0}, stamps, labels, [0, 5, 0, 5], None, counts)
        result = h.export(counts)
        self.assertEqual(result["held_q5"], 1)
        self.assertEqual(result["correct_ns"], "10000000.25")
        self.assertEqual(result["later_wrong_ns"], "39999999.75")
        self.assertEqual(result["end_replacement"], 1)
        self.assertEqual(result["mixed"], 1)
        self.assertEqual(result["repeated_unknown_ns"], "50000000")
        sparse = Counter()
        h.inspect(answers, {0}, stamps, labels, [0, 5, 0, 5], 0, sparse)
        self.assertEqual(sparse["held_ns"], 149999999)
        self.assertEqual(sparse["end_deadline"], 1)

    def test_no_duration_at_exact_deadline_or_observation_end(self):
        self.assertEqual(h.latest([(0, 5)], [449999999])[1][0], "held")
        self.assertEqual(h.latest([(0, 5)], [450000000])[1][0], "expired")
        self.assertEqual(h.latest([(0, 5)], [h.HORIZON])[1][0], "outside")
        cutoff = 474
        times = [(i+4)*h.STEP+1 for i in range(cutoff+1)]
        rows = [(i, 6) for i in range(cutoff+1)]
        answers = {"confirm": rows[:-1]+[(cutoff, 5)], "repeated": rows}
        counts = Counter()
        h.inspect(answers, {cutoff}, times, [0], [5], None, counts)
        self.assertEqual(h.export(counts)["end_horizon"], 1)
        self.assertEqual(counts["held_ns"], h.HORIZON-times[-1])

    def test_actual_receiver_deadline_and_final(self):
        receiver = h.RecheckReceiver()
        key = dict(session=h.TASK[0], task=h.TASK[1], mode="confirm", source="observed")
        receiver.receive(dict(key, tick=4, final=False, responses=[[4, 5, "observed"]]), 200000001)
        self.assertEqual(receiver.current(*h.TASK, 449999999).possible, (5,))
        self.assertEqual(receiver.current(*h.TASK, 450000000).reason, "expired")
        receiver = h.RecheckReceiver()
        for tick in range(4, 10):
            packet = dict(key, tick=tick, final=tick == 9,
                          responses=[[tick, 5, "observed"]])
            view = receiver.receive(packet, tick*h.STEP+1)
        self.assertEqual(view.reason, "observation_ended")
        self.assertEqual(view.possible, tuple(range(6)))

    def test_exact_piecewise_baseline(self):
        rows = [(200000001, 0, 6), (300000001, 2, 3)]
        self.assertEqual(h.comparison(250000001, 550000001, rows),
                         Counter(unknown=50000000, q3=249999999, none=1))
        self.assertEqual(h.split(100, 103, [0, 100, 101, 102, 103], [2, 5, 3, 5, 0]),
                         Counter({5: 2, 3: 1}))


if __name__ == "__main__":
    unittest.main()
