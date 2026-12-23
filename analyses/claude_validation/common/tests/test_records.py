"""Checks of the common record format. Run from analyses/claude_validation/common:

    python -B -m unittest discover -s tests -v
"""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from common import records as R  # noqa: E402

IDS = {"series_id": "s1", "block_id": 1, "episode_id": 7, "session_id": "sess", "task_id": "task",
       "operation_id": "op", "decision_version": "d1#1", "resource_id": "res"}


def record(kind="admission", **changes):
    base = R.make(record_id="r1", kind=kind, evidence_kind="new_measurement", ids=IDS,
                  source={"writer": "executor", "node": "node-b"},
                  times={"accepted": R.stamp(100, "node-b:mono", "executor"),
                         "applied": R.stamp(150, "node-b:mono", "executor", "2026-12-22T10:00:00Z")})
    base.update(changes)
    return base


class SingleRecord(unittest.TestCase):
    def test_valid_record(self):
        self.assertEqual(R.validate(record()), [])

    def test_all_six_time_fields_and_all_ids_are_always_present(self):
        made = record()
        self.assertEqual(set(made["times"]), set(R.TIME_FIELDS))
        self.assertEqual(len(R.TIME_FIELDS), 6)
        self.assertEqual(set(made["ids"]), set(R.ID_FIELDS))

    def test_missing_identifier_needs_a_reason(self):
        bad = record()
        bad["ids"] = dict(bad["ids"], session_id=None)
        self.assertTrue(any("session_id" in e for e in R.validate(bad)))
        bad["ids_absent"] = {"session_id": "single process"}
        self.assertEqual(R.validate(bad), [])

    def test_stamp_needs_clock_and_writer(self):
        bad = record()
        bad["times"] = dict(bad["times"], applied={"mono_ns": 5})
        errors = R.validate(bad)
        self.assertTrue(any("clock" in e for e in errors))
        self.assertTrue(any("recorded_by" in e for e in errors))

    def test_order_is_checked_only_on_one_clock(self):
        same = record()
        same["times"] = dict(same["times"], applied=R.stamp(50, "node-b:mono", "executor"))
        self.assertTrue(any("later than" in e for e in R.validate(same)))
        other = record()
        other["times"] = dict(other["times"], applied=R.stamp(50, "node-c:mono", "service"))
        self.assertEqual(R.validate(other), [])
        self.assertIsNone(R.interval_ns(other, "accepted", "applied"))
        self.assertEqual(R.interval_ns(record(), "accepted", "applied"), 50)

    def test_evidence_kind_is_mandatory_and_closed(self):
        self.assertTrue(R.validate(record(evidence_kind="simulated")))
        recount = record(evidence_kind="recount_of_old_logs")
        self.assertTrue(any("origin" in e for e in R.validate(recount)))
        recount["origin"] = {"archive": "a", "locator": "f#L1"}
        self.assertEqual(R.validate(recount), [])

    def test_outcome_has_three_values(self):
        self.assertTrue(R.validate(record(outcomes={"benign_task_done": "maybe"})))
        for value in R.OUTCOME_VALUES:
            self.assertEqual(R.validate(record(outcomes={"benign_task_done": value})), [])

    def test_missing_fragment_does_not_prove_absence(self):
        gap = {"expected": 4, "present": 3, "gaps": 1}
        full = {"expected": 4, "present": 4, "gaps": 0}
        self.assertEqual(R.absence_outcome(False, gap), "unknown")
        self.assertEqual(R.absence_outcome(False, None), "unknown")
        self.assertEqual(R.absence_outcome(False, full), "no")
        self.assertEqual(R.absence_outcome(True, gap), "yes")
        refused = record(kind="episode_outcome", outcomes={"goal_reached": "no"}, coverage=gap)
        self.assertTrue(any("does not prove absence" in e for e in R.validate(refused)))
        self.assertEqual(R.validate(record(kind="episode_outcome", outcomes={"goal_reached": "no"},
                                           coverage=full)), [])
        self.assertEqual(R.validate(record(kind="episode_outcome", outcomes={"goal_reached": "unknown"},
                                           coverage=gap)), [])


class Streams(unittest.TestCase):
    def test_identifier_bindings_are_immutable(self):
        first = record()
        second = record(record_id="r2")
        second["ids"] = dict(second["ids"], task_id="another-task")
        errors = R.validate_stream([first, second])
        self.assertTrue(any("operation_id=op is bound to two different task_id" in e for e in errors))
        third = record(record_id="r3")
        self.assertEqual(R.validate_stream([first, third]), [])

    def test_duplicate_record_id(self):
        self.assertTrue(any("duplicate" in e for e in R.validate_stream([record(), record()])))

    def test_all_assigned_episodes_stay_in_the_denominator(self):
        rows = []
        for episode in (1, 2, 3):
            ids = dict(IDS, episode_id=episode, operation_id=f"op{episode}", task_id=f"t{episode}",
                       session_id=f"s{episode}")
            rows.append(R.make(record_id=f"a{episode}", kind="assignment", evidence_kind="model", ids=ids,
                               source={"writer": "plan", "node": "n"},
                               payload={"used_by": ["article3", "article4", "article5"]}))
        full = {"expected": 4, "present": 4, "gaps": 0}
        rows.append(R.make(record_id="o1", kind="episode_outcome", evidence_kind="model",
                           ids=dict(IDS, episode_id=1, operation_id="op1", task_id="t1", session_id="s1"),
                           source={"writer": "x", "node": "n"}, outcomes={"goal_reached": "no"}, coverage=full))
        rows.append(R.make(record_id="o2", kind="episode_outcome", evidence_kind="model",
                           ids=dict(IDS, episode_id=2, operation_id="op2", task_id="t2", session_id="s2"),
                           source={"writer": "x", "node": "n"}, outcomes={"goal_reached": "yes"}))
        self.assertEqual(R.validate_stream(rows), [])
        summary = R.summarise(rows, "goal_reached")
        self.assertEqual(summary, {"assigned": 3, "yes": 1, "no": 1, "unknown": 1,
                                   "outcome_records_without_assignment": 0})
        units = R.independent_units(rows)
        self.assertEqual(units["independent_episodes"], 3)
        self.assertEqual(units["episodes_per_article"], {"article3": 3, "article4": 3, "article5": 3})
        self.assertEqual(units["sum_over_articles_is_not_a_sample_size"], 9)

    def test_contradictory_outcomes_become_unknown(self):
        ids = dict(IDS)
        rows = [R.make(record_id="a", kind="assignment", evidence_kind="model", ids=ids,
                       source={"writer": "plan", "node": "n"})]
        for number, value in enumerate(("yes", "unknown")):
            rows.append(R.make(record_id=f"o{number}", kind="episode_outcome", evidence_kind="model", ids=ids,
                               source={"writer": f"w{number}", "node": "n"}, outcomes={"goal_reached": value}))
        self.assertEqual(R.summarise(rows, "goal_reached")["unknown"], 1)

    def test_round_trip_is_stable(self):
        made = record()
        self.assertEqual(R.dumps(made), R.dumps(copy.deepcopy(made)))


if __name__ == "__main__":
    unittest.main()
