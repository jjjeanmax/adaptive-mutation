"""Small independent checks for causal cuts, collisions and exact net gain."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import outcome107 as m


def record(x=4, y=4, p=10000):
    return [0]*3+[x, y]+[0]*17+[p]


def event(time, ref=(1, 0), size=1024, status=200):
    return dict(source="http", received_s=time, occurred_s=time,
                local_ref=ref, bytes=size, status=status)


class OutcomeTests(unittest.TestCase):
    def test_strict_boundaries(self):
        events = [event(.2), event(.5, (1, 1)), event(.7), event(.8)]
        flags, _, n = m.prefix([record()]*11, 10, events, [m.ns(e["received_s"]) for e in events])
        # 14 * .05 differs from .7 in the measured float schedule. Reject such a mismatch.
        with self.assertRaises(ValueError):
            m.chronology(events)
        self.assertEqual(n, 2)
        self.assertTrue(flags["large"])
        self.assertFalse(flags["diverse"])
        self.assertFalse(flags["repeated"])
        self.assertFalse(flags["p5"])

    def test_distinct_objects_not_ids(self):
        log = [record(5, 5), record(p=10001)]
        events = [event(.4), event(.5, (1, 1))]
        flags = m.signs(log, events)
        self.assertTrue(flags["all_three"])
        self.assertEqual(m.signs(log, [event(.4, (7, 8)), event(.5, (7, 9))]), flags)
        for e in (event(.5, (2, 1)), event(.5, (1, 1), 1023), event(.5, (1, 1), status=401)):
            self.assertFalse(m.signs(log, events[:1]+[e])["diverse"])
        self.assertTrue(m.signs(log, events[:1]*2)["repeated"])

    def test_ten_observations_no_lookahead(self):
        scores = [record(5, 5)]+[record()]*10+[record(5, 5)]
        self.assertTrue(m.prefix(scores, 9, [], [])[0]["agreed"])
        self.assertFalse(m.prefix(scores, 10, [], [])[0]["agreed"])

    def test_receipt_and_event_are_not_equivalent(self):
        labels = [0, 100000000], [0, 5]
        clock = m.chronology([dict(event(.15), occurred_s=.05), event(.2)])
        self.assertEqual(m.audit_row(clock, *labels, 200000000, 200000000, 1),
                         (1, 5, "none_by_receipt"))
        self.assertEqual(m.audit_row(clock, *labels, 210000000, 200000000, 1),
                         (1, 5, "during_processing"))
        self.assertEqual(m.audit_row(clock, *labels, 210000000, 205000000, 2),
                         (1, 5, "visible"))
        self.assertEqual(m.audit_row(clock, *labels, 100000000, 100000000, 0),
                         (1, 5, "later_interval"))
        with self.assertRaises(ValueError):
            m.chronology([dict(event(.15), occurred_s=.2)])

    def test_net_gain_and_other_stream(self):
        def row(stream, truth, signature):
            return dict(code=0, truth=truth, signature=signature, stream=stream,
                        active=True, interval=(stream, 0), last=(stream, 1),
                        signs={}, period="visible")
        group = [row(1, 0, "a"), row(1, 5, "a"), row(2, 0, "b"),
                 row(1, 5, "b"), row(1, 5, "b"), row(1, 5, "c")]
        result = m.summarize(group, 0)
        self.assertEqual(result["cross_stream_collision"], 2)
        self.assertEqual(result["oracle_replacement"], dict(no_new_errors=1, maximum_net_gain=2))


if __name__ == "__main__":
    unittest.main()
