"""delivery30 adapter on the real archive files, read-only.

Run from analyses/claude_validation/common:

    python -B -m unittest tests.test_delivery30 -v

The series lies in main (revision dbced49), not in the base of this branch.
Its place is DELIVERY30_ROOT or a sibling work tree ``../main-dbced49``. If it
is not found the archive tests are skipped with a message; a skip is not a pass.
Evidence kind of every number checked here: recount of old logs.
"""
import hashlib
import inspect
import json
import sys
import unittest
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from common import records as R  # noqa: E402
from common.adapters import delivery30 as D  # noqa: E402

ROOT = D.series_root()
NODES = ("observed", "observed_mtd")


def digests(folder):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.iterdir())}


class ConsumerRule(unittest.TestCase):
    """No archive needed."""

    def test_single_answer_is_usable_only_inside_its_validity(self):
        answer = [["q3"], "reason", 1000 + D.AGE_NS]
        self.assertEqual(D.usable(answer, begin=1000, tick=1100, issued=1200, at=1300), ["q3"])
        late = D.usable(answer, begin=1000, tick=1100, issued=1200, at=1000 + D.AGE_NS)
        self.assertEqual(late, list(D.PHASES))
        self.assertEqual(D.usable([["q3"], "reason", None], begin=1000, tick=1100, issued=1200, at=1300),
                         list(D.PHASES))

    def test_multiple_answer_is_passed_as_it_is(self):
        self.assertEqual(D.usable([["q0", "q3"], "reason", None], begin=1000, tick=1100, issued=1200, at=1300),
                         ["q0", "q3"])

    def test_packet_out_of_order_gives_the_full_set(self):
        self.assertEqual(D.usable([["q3"], "reason", 10 ** 12], begin=1000, tick=1300, issued=1200, at=1400),
                         list(D.PHASES))

    def test_counts_keep_every_operation_in_one_class(self):
        rows = [{"role": "q1", "answers": {"bound": ["q1"]}}, {"role": "q1", "answers": {"bound": ["q0"]}},
                {"role": "q1", "answers": {"bound": ["q0", "q1"]}}, {"role": "q1", "answers": {"bound": []}},
                {"role": "q1", "answers": {"bound": ["q0", "q2"]}}]
        self.assertEqual(D.counts(rows), {"n": 5, "right_single": 1, "reference_excluded": 3, "ambiguous": 1})

    def test_records_are_built_without_the_hidden_labelling(self):
        self.assertEqual(set(inspect.signature(D.to_records).parameters), {"archive", "conditions", "used_by"})
        source = inspect.getsource(D.load) + inspect.getsource(D.operations) + inspect.getsource(D.features)
        for name in ("reference.jsonl", "schedule.json", "FROM plan", "FROM orders"):
            self.assertNotIn(name, source)


@unittest.skipIf(ROOT is None, "delivery30 not found: set DELIVERY30_ROOT (main, revision dbced49)")
class Delivery30(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = {node: digests(ROOT / node) for node in NODES}
        cls.archive = {node: D.load(ROOT / node) for node in NODES}
        cls.reference = {node: D.load_scoring_reference(ROOT / node, cls.archive[node]) for node in NODES}
        cls.records = {node: D.to_records(cls.archive[node],
                                          conditions=cls.reference[node].condition_by_session) for node in NODES}
        cls.rows = {node: D.scored_rows(cls.archive[node], cls.reference[node]) for node in NODES}

    def test_archive_is_not_modified_and_nothing_is_added(self):
        for node in NODES:
            self.assertEqual(digests(ROOT / node), self.before[node])
            self.assertEqual(sorted(self.before[node]), ["code.json", "index.json", "issued.jsonl",
                                                         "received.jsonl", "reference.jsonl", "result.sqlite",
                                                         "schedule.json"])

    def test_every_record_is_valid_and_bindings_are_immutable(self):
        for node in NODES:
            self.assertEqual(R.validate_stream(self.records[node]), [])

    def test_record_counts(self):
        for node in NODES:
            kinds = Counter(row["kind"] for row in self.records[node])
            self.assertEqual(dict(kinds), {"assignment": 1080, "estimate": 17280, "admission": 4320,
                                           "receiver_outcome": 4320})
            self.assertEqual({row["evidence_kind"] for row in self.records[node]}, {"recount_of_old_logs"})
            main = [row for row in self.records[node]
                    if row["kind"] == "estimate" and row["payload"]["is_main_variant"]]
            self.assertEqual(len(main), 4320)
            self.assertEqual(len({row["ids"]["operation_id"] for row in main}), 4320)
            self.assertEqual(len({row["ids"]["task_id"] for row in main}), 2160)
            self.assertEqual(len({row["ids"]["session_id"] for row in main}), 1080)

    def test_two_nodes_are_two_series(self):
        series = {node: {row["ids"]["series_id"] for row in self.records[node]} for node in NODES}
        self.assertTrue(all(len(s) == 1 for s in series.values()))
        self.assertNotEqual(series["observed"], series["observed_mtd"])
        units = R.independent_units(self.records["observed"])
        self.assertEqual(units["independent_episodes"], 1080)

    def test_absent_identifiers_are_declared(self):
        rows = self.records["observed"]
        estimate = next(row for row in rows if row["kind"] == "estimate")
        self.assertEqual(set(estimate["ids_absent"]), {"block_id", "decision_version", "resource_id"})
        self.assertIn(estimate["versions"]["task_version"], (1, 2))
        self.assertIsNone(estimate["payload"]["estimator_version"])
        self.assertTrue(estimate["payload"]["estimator_version_absent"])
        assignment = next(row for row in rows if row["kind"] == "assignment")
        self.assertEqual(set(assignment["ids_absent"]),
                         {"block_id", "decision_version", "resource_id", "task_id", "operation_id"})
        self.assertEqual(len(assignment["payload"]["operations"]), 4)
        self.assertEqual(len(assignment["payload"]["tasks"]), 2)

    def test_time_stamps_as_far_as_the_files_give_them(self):
        for node in NODES:
            rows = self.records[node]
            for row in rows:
                present = {name for name, stamp in row["times"].items() if stamp is not None}
                if row["kind"] == "estimate":
                    self.assertEqual(present, {"event", "arrival", "computed", "accepted"})
                elif row["kind"] == "admission":
                    self.assertEqual(present, {"arrival", "computed", "accepted"})
                # no change is applied and nothing is confirmed anywhere in this series
                self.assertIsNone(row["times"]["applied"])
                self.assertIsNone(row["times"]["confirmed"])
            self.assertTrue(all(stamp is None or stamp["wall_utc"] is None
                                for row in rows for stamp in row["times"].values()))
            self.assertEqual(len({stamp["clock"] for row in rows for stamp in row["times"].values()
                                  if stamp is not None}), 1)
            estimate = next(row for row in rows if row["kind"] == "estimate")
            self.assertGreater(R.interval_ns(estimate, "event", "computed"), 0)
        a = next(row for row in self.records["observed"] if row["kind"] == "estimate")
        b = next(row for row in self.records["observed_mtd"] if row["kind"] == "estimate")
        self.assertNotEqual(a["times"]["computed"]["clock"], b["times"]["computed"]["clock"])

    def test_the_estimate_comes_after_the_start_of_the_operation(self):
        for node in NODES:
            estimates = [row for row in self.records[node]
                         if row["kind"] == "estimate" and row["payload"]["is_main_variant"]]
            self.assertEqual(sum(R.interval_ns(row, "event", "computed") > 0 for row in estimates), 4320)

    def test_no_record_carries_the_hidden_labelling(self):
        def keys(value):
            if isinstance(value, dict):
                for key, inner in value.items():
                    yield key
                    yield from keys(inner)
            elif isinstance(value, list):
                for inner in value:
                    yield from keys(inner)
        for node in NODES:
            reference = self.reference[node]
            found = set()
            for row in self.records[node]:
                found.update(keys(row))
            self.assertEqual(found & D.REFERENCE_ONLY_KEYS, set())
            # the planned condition appears only in the plan row, never in an estimate
            for row in self.records[node]:
                if row["kind"] != "assignment":
                    self.assertNotIn("planned_condition", row["payload"])
                    self.assertNotIn(reference.condition_by_session[row["ids"]["session_id"]],
                                     json.dumps(row["payload"].get("inputs", {})))
            self.assertEqual(Counter(row["payload"]["planned_condition"] for row in self.records[node]
                                     if row["kind"] == "assignment"), Counter({c: 180 for c in D.CONDITIONS}))
        without = D.to_records(self.archive["observed"])
        self.assertTrue(all(row["payload"]["planned_condition"] is None
                            for row in without if row["kind"] == "assignment"))

    def test_reference_sources_agree(self):
        for node in NODES:
            self.assertEqual(self.reference[node].disagreements, [])
            self.assertEqual(len(self.reference[node].role_by_operation), 4320)

    def test_readme_table_of_variants(self):
        expected = {"bound": (2520, 720, 1080, 900), "plain": (2040, 600, 1680, 600),
                    "no_context": (0, 0, 4320, 0), "no_case": (120, 1200, 3000, 0)}
        for node in NODES:
            for variant, numbers in expected.items():
                c, ch = D.counts(self.rows[node], variant), D.role_changes(self.rows[node], variant)
                self.assertEqual((c["n"], ch["changes"]), (4320, 1800))
                self.assertEqual((c["right_single"], c["reference_excluded"], c["ambiguous"], ch["both_right"]),
                                 numbers)

    def test_readme_table_of_conditions_and_roles(self):
        expected = {"correct": (720, 0, 0, 300), "missing": (600, 0, 120, 200), "swapped": (600, 0, 120, 200),
                    "stale": (600, 0, 120, 200), "wrong": (0, 0, 720, 0), "common": (0, 720, 0, 0)}
        for node in NODES:
            for condition, numbers in expected.items():
                group = [r for r in self.rows[node] if r["condition"] == condition]
                c, ch = D.counts(group), D.role_changes(group)
                self.assertEqual((c["n"], ch["changes"]), (720, 300))
                self.assertEqual((c["right_single"], c["reference_excluded"], c["ambiguous"], ch["both_right"]),
                                 numbers)
            for role in D.PHASES:
                c = D.counts([r for r in self.rows[node] if r["role"] == role])
                self.assertEqual((c["n"], c["right_single"], c["reference_excluded"], c["ambiguous"]),
                                 (720, 120, 120, 480) if role == "q0" else (720, 480, 120, 120))

    def test_scoring_from_records_equals_scoring_from_journals(self):
        """The records alone, joined with the reference, give the same table."""
        for node in NODES:
            reference = self.reference[node]
            usable = {row["ids"]["operation_id"]: row["payload"]["usable_phases"]["bound"]
                      for row in self.records[node] if row["kind"] == "admission"}
            right = sum(usable[op] == [role] for op, role in reference.role_by_operation.items())
            excluded = sum(role not in usable[op] for op, role in reference.role_by_operation.items())
            self.assertEqual((len(usable), right, excluded), (4320, 2520, 720))

    def test_deadline(self):
        expected = {"observed": (0, 14068422, 112072491), "observed_mtd": (0, 14797187.5, 33535764)}
        for node in NODES:
            d = D.deadline(self.rows[node])
            self.assertEqual((d["n"], d["late"], d["median_ns"], d["max_ns"]), (4320, *expected[node]))
            from_records = [row["payload"]["elapsed_ns"] for row in self.records[node]
                            if row["kind"] == "admission"]
            self.assertEqual(max(from_records), expected[node][2])
            self.assertEqual(Counter(row["outcomes"]["answer_usable_before_deadline"]
                                     for row in self.records[node] if row["kind"] == "admission"),
                             Counter({"yes": 4320}))
            admission = next(row for row in self.records[node] if row["kind"] == "admission")
            self.assertGreaterEqual(R.interval_ns(admission, "arrival", "accepted"), 0)

    def test_what_reveals_membership_in_the_teaching_scenario(self):
        for node in NODES:
            rows = self.rows[node]
            good = [r for r in rows if r["condition"] == "correct"]
            self.assertEqual(len(good), 720)
            self.assertEqual(sum(r["marker_present"] == (r["role"] != "q0") for r in good), 720)
            self.assertEqual(sum(r["order_target_same"] == (r["role"] == "q0") for r in good), 720)
            self.assertEqual(sum((r["launch_channel"] == "case") == (r["role"] != "q0") for r in rows), 4320)
            self.assertEqual(sum(r["marker_present"] == ((r["launch_channel"] == "case")
                                                         != (r["condition"] == "common")) for r in rows), 4320)
            self.assertEqual(sum(D.direct_rule(r) == r["role"] for r in good), 720)
            right = sum(D.direct_rule(r) == r["role"] for r in rows)
            self.assertEqual((right, len(rows) - right), (3600, 720))
            self.assertEqual(sum(D.direct_rule(r) != r["role"] for r in rows if r["condition"] == "common"), 720)

    def test_answers_are_a_function_of_the_plan_cell(self):
        """60 plan cells, one stored answer each: the 4320 results are not 4320 independent trials."""
        for node in NODES:
            reference = self.reference[node]
            ops = {op["operation"]: op for op in D.operations(self.archive[node])}
            cells = {}
            for r in self.rows[node]:
                key = (r["condition"], r["role"], reference.mechanism_by_operation[r["operation"]])
                cells.setdefault(key, set()).add(json.dumps(ops[r["operation"]]["replies"]["bound"][:2]))
            self.assertEqual(len(cells), 60)
            self.assertEqual(max(map(len, cells.values())), 1)

    def test_packet_hash_is_recomputed_from_the_journal(self):
        for node in NODES:
            self.assertEqual(sum(op["packet_sha256_matches"] for op in D.operations(self.archive[node])), 4320)

    def test_readback_lies_in_the_verified_cell(self):
        for node in NODES:
            rows = [row for row in self.records[node] if row["kind"] == "receiver_outcome"]
            self.assertEqual(sum(row["payload"]["cell_matches_verified_object"]
                                 and row["payload"]["session_matches"] for row in rows), 4320)
            self.assertFalse(any("goal_reached" in row["outcomes"] for row in self.records[node]))
            self.assertEqual(R.summarise(self.records[node], "goal_reached"),
                             {"assigned": 1080, "yes": 0, "no": 0, "unknown": 1080,
                              "outcome_records_without_assignment": 0})


if __name__ == "__main__":
    unittest.main()
