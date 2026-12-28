"""Synthetic, anonymous fixtures for the passive next-POST diagnostic."""
from collections import Counter
import unittest
from unittest.mock import patch

import transfer262 as t


def previous(hist, at=10, lane=0, service=1, path="/relay", status=200,
             linked=False, method="POST"):
    hist.close(lane, at, service, method, path, status, linked)


def follow(hist, at=20, lane=0, service=1, method="POST"):
    return hist.observe(lane, at, service, method)


class CausalCheck(unittest.TestCase):
    def test_strict_order_same_service_and_gap(self):
        hist = t.History()
        previous(hist)
        for at in (0, 10, 11+t.GAP):
            self.assertEqual(follow(hist, at), ())
        for at in (11, 10+t.GAP):
            self.assertIn("relay", follow(hist, at))
        self.assertEqual(follow(hist, method="GET"), ())
        self.assertEqual(follow(hist, service=2), ())
        self.assertEqual(follow(hist, lane=1), ())

    def test_previous_success_and_subtype_only(self):
        for status in (199, 200, 201, 299, 300, 404):
            hist = t.History()
            previous(hist, status=status)
            self.assertEqual(bool(follow(hist)), 200 <= status < 300)
        for path, verb in (("/session", "POST"), ("/relay", "GET"), ("/items", "GET")):
            hist = t.History()
            previous(hist, path=path, method=verb)
            self.assertEqual(follow(hist), ())

    def test_other_lane_never_fills_a_gap_or_changes_its_neighbour(self):
        hist = t.History()
        previous(hist, linked=True)
        previous(hist, at=12, lane=1, path="/handoff")
        self.assertIn("linked", follow(hist))
        self.assertNotIn("linked", follow(hist, lane=1))
        self.assertNotIn("different", follow(hist, lane=1))
        previous(hist, at=14, method="GET", path="/items")
        self.assertFalse(follow(hist))
        self.assertTrue(follow(hist, lane=1))

    def test_unknown_binding_resets_both_lanes(self):
        hist = t.History()
        previous(hist)
        previous(hist, at=11, lane=1)
        previous(hist, at=12, lane=None)
        self.assertFalse(follow(hist))
        self.assertFalse(follow(hist, lane=1))

    def test_prerequisites_for_different_subtypes(self):
        for first, last in (("relay", "handoff"), ("handoff", "relay")):
            hist = t.History()
            previous(hist, path="/" + first)
            previous(hist, path="/" + last, at=15)
            signal = follow(hist)
            self.assertIn("different", signal)
            self.assertIn(first + "_" + last, signal)
            self.assertNotIn(last + "_" + first, signal)
        for kwargs in ({"service":2}, {"path":"/handoff"}, {"status":401}, {"at":15}):
            hist = t.History()
            previous(hist, **kwargs)
            previous(hist, path="/handoff", at=15)
            self.assertNotIn("different", follow(hist))


def example(*, lane=0, phase=4, status=200, path="/handoff", received=None):
    events = [dict(source="http", received_s=0.01, occurred_s=0.009, method="POST",
                   path="/relay", target="east", status=200),
              dict(source="http", received_s=0.012, target="peer"),
              dict(source="flow", received_s=0.012),
              dict(source="http", received_s=0.02, occurred_s=0.019, method="POST",
                   path=path, target="east", status=status)]
    changes = [] if received is None else [
        {"from":"east", "to":"west", "completed_s":0.009, "received_s":received}]
    record = dict(events=events, mutations=changes, observation_end_s=1)
    with patch.object(t.a.ARCH.p, "targets", return_value={0:(lane, 2), 3:(lane, phase)}):
        return list(t.inspect(record, Counter()))


class Verification(unittest.TestCase):
    def test_current_type_result_phase_and_lane_do_not_select(self):
        expected = example()[0][0]
        for lane in (0, 1):
            for phase in range(6):
                for status in (200, 401):
                    for path in ("/handoff", "/session"):
                        signal, _, owner, kind, truth = example(lane=lane, phase=phase,
                                                               status=status, path=path)[0]
                        self.assertEqual(signal, expected)
                        self.assertEqual(owner, lane)
                        self.assertEqual(truth, phase if lane else 0)
                        self.assertEqual(kind, path == "/handoff")
                        self.assertNotIn("linked", signal)

    def test_change_only_if_received_between_the_two_records(self):
        for time in (0.01, 0.015, 0.02, None):
            signal = example(received=time)[0][0]
            self.assertEqual("no_change" in signal, time != 0.015)
            self.assertEqual("relay_no_change" in signal, time != 0.015)

    def test_counts_allow_counterexamples_and_repeated_runs(self):
        first = example(lane=1, phase=4) + example(lane=0, path="/session")
        second = example(lane=1, phase=3)
        data = t.summarize([first, second])
        row = data["previous_forward"]
        self.assertEqual((row["n"], row["runs"], row["forward"]), (3, 2, 2))
        self.assertEqual(row["phases"], [1, 0, 0, 1, 1, 0])
        self.assertEqual((row["routine"], row["routine_forward"]), (1, 0))
        self.assertEqual((row["q4"], row["q4_forward"]), (1, 1))
        self.assertEqual(data["linked"]["n"], 0)

    def test_new_source_structure_requires_revisiting_binding_contract(self):
        new = dict(events=[dict(source="flow", request_id="x", downstream_request_id="y")])
        with self.assertRaises(ValueError):
            t.support(new, Counter())


if __name__ == "__main__":
    unittest.main()
