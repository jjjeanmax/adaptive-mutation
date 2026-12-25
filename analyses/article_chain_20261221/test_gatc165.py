"""Synthetic, offline checks for the aggregate-only workload audit."""
import json
import unittest

from gatc165 import audit, read_stats, timing, verify


def sample(times, *, prepared=False, child=False):
    s = dict(session_id="test-only", n_steps=len(times), n_tool_calls=len(times),
             start_rel_ms=0, end_rel_ms=max(t for t in times if t is not None) + 10,
             n_failures=0, is_eval=prepared, is_subagent=child, duration_resolution="ms")
    steps = [dict(session_id=s["session_id"], step_index=i, t_rel_ms=t,
                  step_type="retrieval", tool_verb="read", duration_ms=10,
                  tool_ok=True, exit_code=None) for i, t in enumerate(times)]
    return s, steps


class WorkloadTest(unittest.TestCase):
    def test_hash_rejects_modified_file(self):
        with self.assertRaises(ValueError):
            verify("steps.jsonl", b"changed")

    def test_missing_equals_and_failed_are_distinct(self):
        counts = read_stats([dict(duration_ms=d, t_rel_ms=0, tool_ok=ok)
                             for d, ok in [(None, True), (250, None), (251, False), (10, True)]])
        self.assertEqual(counts["known_duration"], 3)
        self.assertEqual(counts["ok_missing_duration"], 1)
        self.assertEqual(counts["unknown_outcome"], 1)
        self.assertEqual(counts["equal_250"], 1)
        self.assertEqual(counts["longer_250"], 1)
        self.assertEqual(counts["ok_longer_250"], 0)
        self.assertEqual(counts["shorter_250"], 1)

    def test_decreases_across_missing_times(self):
        _, steps = sample([20, None, 10, 10])
        clock = timing(steps)
        self.assertEqual(clock["adjacent_decreases"], 1)
        self.assertEqual(clock["repeated_timestamp_extra"], 1)
        self.assertEqual(clock["missing_time"], 1)

    def test_nested_clock_filters_and_no_identifier_output(self):
        for times, ordered, strict in [([1, 2], 1, 1), ([0, 0, 1], 1, 0), ([2, 1], 0, 0),
                                       ([3, 60003], 0, 0), ([1, None, 2], 0, 0)]:
            s, steps = sample(times)
            result = audit([s], steps)
            self.assertNotIn(s["session_id"], json.dumps(result))
            self.assertEqual(result["reads"]["ordered_ms"]["sessions"], ordered)
            self.assertEqual(result["reads"]["strictly_ordered_ms"]["sessions"], strict)

    def test_prepared_and_child_runs_excluded_only_from_subsets(self):
        for flags in [dict(prepared=True), dict(child=True)]:
            s, steps = sample([0, 1], **flags)
            counts = audit([s], steps)["reads"]
            self.assertEqual(counts["all"]["reads"], 2)
            self.assertEqual(counts["unflagged"]["reads"], 0)

    def test_link_count_and_end_checked(self):
        s, steps = sample([1, 2])
        for change in [dict(n_steps=10), dict(end_rel_ms=11), dict(session_id="alien")]:
            with self.assertRaises(ValueError):
                audit([s | change], steps)
        with self.assertRaises(ValueError):
            audit([s], steps[::-1])


if __name__ == "__main__":
    unittest.main()
