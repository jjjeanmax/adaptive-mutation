"""Adapters are tested on the real archive files, read-only.

Run from analyses/claude_validation/common:

    python -B -m unittest discover -s tests -v

The Article 5 series lives on another branch. If its work tree is not found
(see common/paths.py) those tests are skipped with an explicit message; a skip
is not a pass.
"""
import copy
import hashlib
import sys
import unittest
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from common import paths, records as R  # noqa: E402
from common.adapters import article5_series1, closed_loop  # noqa: E402

MEASURED = paths.CLOSED_LOOP / "measured"
CONTRAST26 = paths.CLOSED_LOOP / "contrast26" / "observed"


def digests(folder):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.iterdir()) if p.is_file()}


class ClosedLoopPilot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = digests(MEASURED)
        cls.archive = closed_loop.load(MEASURED)
        cls.rows = closed_loop.to_records(cls.archive)

    def test_archive_is_not_modified(self):
        self.assertEqual(digests(MEASURED), self.before)

    def test_every_record_is_valid_and_bindings_are_immutable(self):
        self.assertEqual(R.validate_stream(self.rows), [])

    def test_record_counts(self):
        kinds = Counter(row["kind"] for row in self.rows)
        self.assertEqual(kinds["assignment"], 160)
        self.assertEqual(kinds["estimate"], 160)
        self.assertEqual(kinds["constraint_check"], 160)
        self.assertEqual(kinds["admission"], 160)
        self.assertEqual(kinds["confirmation"], 160)
        self.assertEqual(kinds["client_observation"], 640)
        self.assertEqual(kinds["receiver_outcome"], 640)
        self.assertEqual(kinds["episode_outcome"], 160)

    def test_changes_83_of_90_permitted(self):
        permitted = sum(row["payload"]["permitted_action"] != "a0"
                        for row in self.rows if row["kind"] == "constraint_check")
        self.assertEqual(permitted, 90)
        summary = R.summarise(self.rows, "change_applied")
        self.assertEqual(summary, {"assigned": 160, "yes": 83, "no": 77, "unknown": 0,
                                   "outcome_records_without_assignment": 0})

    def test_goal_outcome_has_no_unknown_when_all_receipts_are_present(self):
        summary = R.summarise(self.rows, "goal_reached")
        self.assertEqual(summary["assigned"], 160)
        self.assertEqual(summary["unknown"], 0)
        self.assertEqual(summary["yes"] + summary["no"], 160)

    def test_missing_decision_and_resource_identifiers_are_declared(self):
        row = self.rows[0]
        self.assertIsNone(row["ids"]["decision_version"])
        self.assertIsNone(row["ids"]["resource_id"])
        self.assertEqual(set(row["ids_absent"]), {"decision_version", "resource_id"})

    def test_clocks_of_different_nodes_are_kept_apart(self):
        estimate = next(row for row in self.rows if row["kind"] == "estimate")
        self.assertNotEqual(estimate["times"]["event"]["clock"], estimate["times"]["computed"]["clock"])
        self.assertIsNone(R.interval_ns(estimate, "event", "computed"))
        self.assertGreaterEqual(R.interval_ns(estimate, "arrival", "computed"), 0)
        self.assertTrue(all(stamp is None or stamp["wall_utc"] is None
                            for row in self.rows for stamp in row["times"].values()))

    def test_a_dropped_receiver_record_gives_unknown_not_no(self):
        outcome = next(row for row in self.rows
                       if row["kind"] == "episode_outcome" and row["outcomes"]["goal_reached"] == "no")
        operation = outcome["ids"]["operation_id"]
        damaged = copy.copy(self.archive)
        kept, dropped = [], 0
        for line, row in self.archive["recorder"]:
            if row["identity"]["operation"] == operation and row["answer"].get("slot") == 4:
                dropped += 1
                continue
            kept.append((line, row))
        self.assertEqual(dropped, 1)
        damaged["recorder"] = kept
        rows = closed_loop.to_records(damaged)
        again = next(row for row in rows
                     if row["kind"] == "episode_outcome" and row["ids"]["operation_id"] == operation)
        self.assertEqual(again["outcomes"]["goal_reached"], "unknown")
        self.assertEqual(again["coverage"], {"expected": 4, "present": 3, "gaps": 1})
        self.assertEqual(R.validate_stream(rows), [])
        self.assertEqual(R.summarise(rows, "goal_reached")["unknown"], 1)


class ClosedLoopContrast26(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = closed_loop.read(CONTRAST26, used_by=("article3", "article5"))

    def test_valid_and_complete(self):
        self.assertEqual(R.validate_stream(self.rows), [])
        kinds = Counter(row["kind"] for row in self.rows)
        self.assertEqual(kinds["assignment"], 960)
        self.assertEqual(kinds["estimate"], 960)
        self.assertEqual(kinds["admission"], 960)
        self.assertEqual(kinds["client_observation"], 3840)
        receipts = sum(row["kind"] == "receiver_outcome" and row["payload"]["record_kind"] == "receipt"
                       for row in self.rows)
        self.assertEqual(receipts, 3840)

    def test_one_series_is_not_multiplied_by_the_number_of_articles(self):
        units = R.independent_units(self.rows)
        self.assertEqual(units["independent_episodes"], 960)
        self.assertEqual(units["episodes_per_article"], {"article3": 960, "article5": 960})

    def test_outcomes_keep_all_assigned(self):
        summary = R.summarise(self.rows, "goal_reached")
        self.assertEqual(summary["assigned"], 960)
        self.assertEqual(summary["yes"] + summary["no"] + summary["unknown"], 960)


@unittest.skipIf(paths.series1_zip() is None,
                 "Article 5 branch work tree not found: set ARTICLE5_BRANCH_ROOT (commit b27419b)")
class Article5Series1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.zip_path = paths.series1_zip()
        cls.before = hashlib.sha256(cls.zip_path.read_bytes()).hexdigest()
        cls.rows = article5_series1.read(cls.zip_path)

    def test_archive_is_not_modified(self):
        self.assertEqual(hashlib.sha256(self.zip_path.read_bytes()).hexdigest(), self.before)

    def test_valid(self):
        self.assertEqual(R.validate_stream(self.rows), [])

    def test_counts(self):
        kinds = Counter(row["kind"] for row in self.rows)
        self.assertEqual(kinds["assignment"], 144)
        self.assertEqual(kinds["admission"], 144)
        self.assertEqual(kinds["client_observation"], 2880)
        self.assertEqual(kinds["estimate"], 0)
        self.assertEqual(kinds["receiver_outcome"], 0)

    def test_applied_96_of_144_and_goal_unknown_for_all(self):
        self.assertEqual(R.summarise(self.rows, "change_applied"),
                         {"assigned": 144, "yes": 96, "no": 48, "unknown": 0,
                          "outcome_records_without_assignment": 0})
        self.assertEqual(R.summarise(self.rows, "goal_reached")["unknown"], 144)

    def test_one_clock_allows_durations(self):
        admission = next(row for row in self.rows
                         if row["kind"] == "admission" and row["times"]["applied"] is not None)
        self.assertGreaterEqual(R.interval_ns(admission, "accepted", "applied"), 0)
        self.assertGreaterEqual(R.interval_ns(admission, "computed", "accepted"), 0)

    def test_declared_gaps(self):
        row = self.rows[0]
        self.assertEqual(set(row["ids_absent"]), {"session_id", "task_id", "operation_id"})
        self.assertIsNotNone(row["ids"]["decision_version"])
        self.assertEqual(row["ids"]["resource_id"], "config.binding")


if __name__ == "__main__":
    unittest.main()
