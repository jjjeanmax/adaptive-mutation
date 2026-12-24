"""Synthetic tests of the prior-only score and the independent client-blind controls."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prior109 as p


def ms(x):
    return x * 1_000_000 * p.SCALE


def check(rows, at, phase=5, bounds=(0,), labels=(5,), first=None):
    records = [(ms(t), ms(cut), ms(k), answer) for t, cut, k, answer in rows]
    schedule = None, records, [r[0] for r in records]
    return p.prior(schedule, ms(at), ms(first if first is not None else at), phase,
                   [ms(t) for t in bounds], labels)


class PriorTests(unittest.TestCase):
    def test_strictly_before_and_unknown_overrides(self):
        rows = [(220, 200, 200, 5), (260, 250, 250, 6)]
        self.assertEqual(check(rows, 220)["state"], "none")
        self.assertTrue(check(rows, 260)["strict"])
        self.assertEqual(check(rows, 261)["state"], "unknown")
        self.assertEqual(check(rows, 500)["state"], "expired")

    def test_exact_boundary_and_reentry(self):
        rows = [(305, 200, 300, 5)]
        r = check(rows, 310, bounds=(0, 200), labels=(0, 5))
        self.assertTrue(r["match"])
        self.assertFalse(r["strict"])
        self.assertFalse(r["reentry"])
        r = check(rows, 310, bounds=(0, 210, 230), labels=(5, 0, 5))
        self.assertTrue(r["reentry"])
        self.assertFalse(r["strict"])
        self.assertTrue(check(rows, 310, bounds=(0, 199), labels=(0, 5))["strict"])

    def test_exclude_internal_events_separately_from_arrival(self):
        rows = [(305, 200, 300, 5)]
        self.assertFalse(check(rows, 310, first=299)["no_related_record"])
        self.assertTrue(check(rows, 310, first=300)["no_related_record"])
        self.assertFalse(check(rows, 310, first=305)["before_internal"])
        self.assertTrue(check(rows, 310, first=306)["before_internal"])

    def test_overlap_with_unknown_correspondence(self):
        def event(i, source="http", target="peer"):
            return dict(source=source, occurred_s=i, received_s=i, method="GET",
                        path="/relay/a", status=200, target=target, bytes=1212)
        events = [event(1), event(2, "flow"), event(3), event(4, target="z"),
                  event(5, "flow"), event(6, target="y")]
        self.assertEqual(p.earliest(events), {3: p.clock(1), 5: p.clock(1)})
        with self.assertRaises(ValueError):
            p.earliest(events[1:])
        with self.assertRaises(ValueError):
            p.earliest(events[:-1])

    def test_delivery_sorting_never_reinstates_old(self):
        accepted, status = p.latest([(2, 5), (1, 0), (3, 5), (3, 6)],
                                     [200000001, 250000001, 300000001, 350000001])
        self.assertEqual(status[0], "older")
        self.assertEqual(status[2], "same_packet")
        self.assertEqual([x[-1] for x in accepted], [0, 6])

    def test_lost_read_remains_in_pre_read_denominator(self):
        r = check([(305, 200, 300, 5)], 310)
        counts = p.Counter()
        p.pair(counts, r, r, True, False)
        self.assertEqual(counts["pairs"], 1)
        self.assertEqual(counts["both_strict"], 1)
        self.assertEqual(counts["strict_despite_loss"], 1)
        self.assertEqual(counts["after"], 0)


if __name__ == "__main__":
    unittest.main()
