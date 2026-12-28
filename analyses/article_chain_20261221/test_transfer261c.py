"""Neutral fixture streams. Neither online clients nor downloaded logs."""
from collections import Counter
import unittest
from unittest.mock import patch

import transfer261c as t
from phase_request_opening_scope import Change


def pattern(*, lane=1, phase=3, failures=3, delta=10, available=True, note=None):
    rows = []
    for i, status in enumerate([401]*failures + [200, None], 1):
        rows.append((i*delta, lane, 7, status, status is None, phase, available, note))
    return rows


def found(events):
    return list(t.matches(events, Counter()))


def edit(rows, i, column, value):
    updated = list(rows)
    record = list(updated[i])
    record[column] = value
    updated[i] = tuple(record)
    return updated


class FirstRead(unittest.TestCase):
    def test_require_the_whole_consecutive_sequence(self):
        for n in range(7):
            expected = [(1, "no_notice", 3)] if n >= 3 else []
            self.assertEqual(found(pattern(failures=n)), expected)
        for index in range(4):
            for value in (None, 403, 201):
                self.assertEqual(found(edit(pattern(), index, 3, value)), [])

    def test_only_the_first_following_read_counts(self):
        first = pattern()
        second = (60, 1, 7, None, True, 5, True, None)
        self.assertEqual(found(first + [second]), [(1, "no_notice", 3)])
        self.assertEqual(found(edit(first, -1, 2, 8) + [second]), [])
        self.assertEqual(found(edit(first, -1, 4, False) + [second]), [])

    def test_every_event_has_the_same_service(self):
        for i in range(5):
            self.assertEqual(found(edit(pattern(), i, 2, 8)), [])

    def test_strict_order_and_inclusive_local_gaps(self):
        self.assertTrue(found(pattern(delta=t.GAP)))
        self.assertFalse(found(pattern(delta=t.GAP+1)))
        for i in range(1, 5):
            self.assertFalse(found(edit(pattern(), i, 0, i*10)))
            self.assertFalse(found(edit(pattern(), i, 0, i*10+t.GAP+1)))

    def test_other_line_is_independent_and_unassigned_breaks_both(self):
        events = sorted(pattern(lane=0, phase=4) + pattern(lane=1), key=lambda x:x[0])
        self.assertEqual(found(events), [(0, "no_notice", 4), (1, "no_notice", 3)])
        events.insert(6, (35, None, 9, None, True, 1, True, None))
        self.assertFalse(found(events))

    def test_visible_change_requires_old_service_and_strict_bounds(self):
        for notice, expected in ((Change(7, 41, 41), "notice"),
                                 (Change(7, 41, 49), "notice"),
                                 (Change(7, 40, 49), "no_notice"),
                                 (Change(7, 41, 50), "no_notice"),
                                 (Change(8, 41, 49), "no_notice")):
            self.assertEqual(found(pattern(note=notice)), [(1, expected, 3)])
        self.assertEqual(found(pattern(available=False)), [(1, "unknown_delivery", 3)])

    def test_phase_not_used_for_selection_and_routine_reported_separately(self):
        repeated = pattern(lane=0, phase=5) + [
            (at + 100, *remaining) for at, *remaining in pattern(lane=0, phase=2)]
        runs = [pattern(phase=j) for j in range(6)] + [repeated]
        result = t.summarize(runs)
        groups = result["groups"]
        self.assertEqual(groups["other"]["all"]["phases"], [1]*6)
        self.assertEqual(groups["routine"]["all"]["phases"], [2, 0, 0, 0, 0, 0])
        self.assertEqual(groups["routine"]["all"]["stream_phases"], [0, 0, 1, 0, 0, 1])
        self.assertEqual(groups["all"]["no_notice"]["runs"], 7)
        self.assertEqual(groups["all"]["no_notice"]["n"], 8)

    def test_adapter_ignores_response_fields_of_current_get(self):
        events = [dict(received_s=i/100, source="http", method="POST",
                       path="/session", status=code, target="tree")
                  for i, code in enumerate((401, 401, 401, 200), 1)]
        events.append(dict(received_s=0.045, source="http", target="peer"))
        events.append(dict(received_s=0.05, source="http", method="GET", target="tree"))
        run = dict(events=events, observation_end_s=1, mutations=[
            {"from":"tree", "to":"flower", "completed_s":0.041}])
        for received, expected in ((None, "unknown_delivery"), (0.05, "no_notice"),
                                    (0.049, "notice")):
            if received is not None:
                run["mutations"][0]["received_s"] = received
            labels = {j:(1, 3) for j in (0, 1, 2, 3, 5)}
            with patch.object(t.a.ARCH.p, "targets", return_value=labels):
                self.assertEqual(found(t.arrivals(run)), [(1, expected, 3)])


if __name__ == "__main__":
    unittest.main()
