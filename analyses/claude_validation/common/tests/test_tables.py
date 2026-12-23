"""Tests for common/tables.py.

Run from analyses/claude_validation/common:

    python -B -m unittest tests.test_tables -v

Most tests use a small synthetic stream. Two classes read real archives
through the existing adapters, read-only; they are skipped with a message if
the archive is not found. A skip is not a pass.
"""
import copy
import hashlib
import random
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from common import pairs as P, paths, records as R, tables as T  # noqa: E402
from common.adapters import article5_series1, closed_loop  # noqa: E402

CONTRAST26 = paths.CLOSED_LOOP / "contrast26" / "observed"
CLOCK = "coordinator:test"
FULL = {"expected": 4, "present": 4, "gaps": 0}
GAP = {"expected": 4, "present": 3, "gaps": 1}


def ids(episode, block="b1", version=None):
    return {"series_id": "s", "block_id": block, "episode_id": episode, "session_id": f"se{episode}",
            "task_id": f"t{episode}", "operation_id": f"o{episode}", "decision_version": version,
            "resource_id": "r"}


def make(kind, episode, suffix, writer, *, block="b1", version=None, times=None, **extra):
    absent = {} if version is not None else {"decision_version": "not recorded in this test"}
    return R.make(record_id=f"s/{episode}/{suffix}", kind=kind, evidence_kind="model",
                  ids=ids(episode, block, version), ids_absent=absent,
                  source={"writer": writer, "node": writer + "-node"}, times=times, **extra)


def episode(number, block, policy, role, *, action="aE", outcome="no", coverage=FULL,
            sla="no", estimate_at=10, decided_at=20):
    """Decision side and outcome side of one complete synthetic episode."""
    name = "goal_reached" if role == "goal" else "regular_task_done"
    decision_side = [
        make("assignment", number, "assignment", "source", block=block,
             payload={"policy": policy, "task_role": role}),
        make("estimate", number, "estimate", "observer", block=block,
             times={"arrival": R.stamp(estimate_at - 1, CLOCK, "coordinator"),
                    "computed": R.stamp(estimate_at, CLOCK, "coordinator")},
             payload={"phases": ["q1"], "features": ["order"], "estimator_version": "e/1",
                      "forecasts": {"latency_ns": 5}, "constraints": {"max_latency_ns": 9}}),
        make("choice", number, "choice", "controller", block=block,
             payload={"candidate_action": action, "admissible_actions": ["a0", "aE", "aS"], "cost": 1}),
        make("constraint_check", number, "check", "controller", block=block,
             times={"computed": R.stamp(decided_at, CLOCK, "coordinator")},
             payload={"permitted_action": action, "reason": "admitted" if action != "a0" else "hold",
                      "deadline_ns": 250}),
        make("apply", number, "apply", "executor", block=block,
             outcomes={"change_applied": "yes" if action != "a0" else "no"},
             coverage={"expected": 1, "present": 1, "gaps": 0},
             payload={"requested_action": action, "applied_action": action}),
        make("confirmation", number, "confirmation", "controller", block=block),
    ]
    outcome_side = [
        make("receiver_outcome", number, "receiver", "receiver", block=block),
        make("client_observation", number, "load", "load-meter", block=block),
        make("episode_outcome", number, "outcome/delivery", "analysis", block=block,
             outcomes={name: outcome}, coverage=coverage, payload={"deadline_ns": 3000}),
        make("episode_outcome", number, "outcome/service", "analysis", block=block,
             outcomes={"sla_violated": sla}, coverage=FULL),
    ]
    return decision_side, outcome_side


def stream(*episodes):
    decision_side, outcome_side = [], []
    for left, right in episodes:
        decision_side += left
        outcome_side += right
    return decision_side, outcome_side


class Split(unittest.TestCase):
    def test_kinds_are_separated(self):
        left, right = episode(1, "b1", "move", "goal")
        fault = make("fault_injection", 1, "fault", "proxy")
        mixed = left + right + [fault]
        random.Random(1).shuffle(mixed)
        decision_side, outcome_side = T.split(mixed)
        self.assertEqual({r["kind"] for r in outcome_side},
                         {"receiver_outcome", "client_observation", "episode_outcome"})
        self.assertEqual(len(decision_side), len(left) + 1)
        self.assertEqual(len(outcome_side), len(right))

    def test_every_kind_of_the_format_has_a_place(self):
        placed = T.PLAN_KINDS + T.OBSERVATION_KINDS + T.DECISION_KINDS + T.OUTCOME_KINDS + T.OUTSIDE_KINDS
        self.assertEqual(sorted(placed), sorted(R.KINDS))
        self.assertEqual(len(placed), len(set(placed)))

    def test_check_stream_reports_format_violations(self):
        left, right = episode(1, "b1", "move", "goal", coverage=GAP)     # "no" without coverage
        with self.assertRaises(T.TableError):
            T.check_stream(left + right)
        left, right = episode(1, "b1", "move", "goal")
        T.check_stream(left + right)


class Observations(unittest.TestCase):
    def test_row_per_estimate_with_required_items(self):
        decision_side, _ = stream(episode(1, "b1", "move", "goal"))
        rows = T.observations(decision_side)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["missing"], [])
        self.assertEqual((row["block_id"], row["episode_id"], row["operation_id"]), ("b1", 1, "o1"))
        self.assertEqual(row["estimator_version"], "e/1")
        self.assertEqual(row["available_at"]["mono_ns"], 9)

    def test_assigned_episode_without_estimate_keeps_an_empty_row(self):
        decision_side, _ = stream(episode(1, "b1", "move", "goal"))
        decision_side = [r for r in decision_side if r["kind"] != "estimate"]
        rows = T.observations(decision_side)
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["present"])
        self.assertEqual(set(rows[0]["missing"]), set(T.REQUIRED_OBSERVATION))
        summary = T.missing_summary(rows, T.REQUIRED_OBSERVATION)
        self.assertEqual(summary["rows"], 1)
        self.assertEqual(summary["missing"]["phases"], 1)

    def test_outcome_records_are_refused(self):
        left, right = episode(1, "b1", "move", "goal")
        with self.assertRaises(T.TableError):
            T.observations(left + right)


class Decisions(unittest.TestCase):
    def test_row_content(self):
        decision_side, _ = stream(episode(1, "b1", "move", "goal", action="aE"),
                                  episode(2, "b1", "move", "regular", action="a0"))
        rows = T.decisions(decision_side)
        self.assertEqual(len(rows), 2)
        first, second = rows
        self.assertEqual(first["missing"], [])
        self.assertEqual((first["policy"], first["task_role"], first["chosen_action"],
                          first["permitted_action"], first["applied_action"]),
                         ("move", "goal", "aE", "aE", "aE"))
        self.assertEqual(first["admissible_actions"], ["a0", "aE", "aS"])
        self.assertFalse(first["keeps_configuration"])
        self.assertTrue(first["separate_executor_record"])
        self.assertEqual(first["change_applied"], "yes")
        self.assertEqual(first["decision_deadline_ns"], 250)
        self.assertTrue(second["keeps_configuration"])
        self.assertEqual(second["keep_reason"], "hold")
        self.assertEqual(second["change_applied"], "no")

    def test_assigned_episode_without_a_decision_keeps_a_row(self):
        decision_side, _ = stream(episode(1, "b1", "move", "goal"))
        only_plan = [r for r in decision_side if r["kind"] == "assignment"]
        rows = T.decisions(only_plan)
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["present"])
        self.assertIsNone(rows[0]["chosen_action"])
        self.assertEqual(rows[0]["change_applied"], "unknown")
        self.assertIn("chosen_action", rows[0]["missing"])
        self.assertIn("separate_executor_record", rows[0]["missing"])

    def test_executor_record_by_the_controller_itself_is_not_separate(self):
        decision_side, _ = stream(episode(1, "b1", "move", "goal"))
        for record in decision_side:
            if record["kind"] == "apply":
                record["source"]["writer"] = "controller"
        self.assertFalse(T.decisions(decision_side)[0]["separate_executor_record"])

    def test_two_versions_of_a_decision_give_two_rows(self):
        base = [make("assignment", 1, "assignment", "source", payload={"policy": "move", "task_role": "goal"})]
        for version, action in (("v1", "aE"), ("v2", "aS")):
            base.append(make("choice", 1, "choice/" + version, "controller", version=version,
                             payload={"candidate_action": action}))
        self.assertEqual(R.validate_stream(base), [])
        rows = T.decisions(base)
        self.assertEqual([(r["decision_version"], r["chosen_action"]) for r in rows],
                         [("v1", "aE"), ("v2", "aS")])

    def test_outcome_records_are_refused(self):
        left, right = episode(1, "b1", "move", "goal")
        with self.assertRaises(T.TableError):
            T.decisions(left + right)

    def test_decision_for_an_unassigned_episode_is_an_error(self):
        left, _ = episode(1, "b1", "move", "goal")
        with self.assertRaises(T.TableError):
            T.decisions([r for r in left if r["kind"] != "assignment"])

    def test_availability_is_compared_on_one_clock_only(self):
        early, _ = episode(1, "b1", "move", "goal", estimate_at=10, decided_at=20)
        late, _ = episode(2, "b1", "move", "regular", estimate_at=30, decided_at=20)
        other, _ = episode(3, "b2", "move", "goal")
        for record in other:
            if record["kind"] == "estimate":
                for name in ("arrival", "computed"):
                    record["times"][name]["clock"] = "observer:other"
        none, _ = episode(4, "b2", "move", "regular")
        none = [r for r in none if r["kind"] != "estimate"]
        records = early + late + other + none
        result = T.availability(T.observations(records), T.decisions(records))
        self.assertEqual(result, {"before_decision": 1, "after_decision": 1, "not_comparable": 1,
                                  "no_estimate": 1, "no_decision_stamp": 0})


class Seal(unittest.TestCase):
    def setUp(self):
        self.decision_side, self.outcome_side = stream(
            episode(1, "b1", "keep", "goal", action="a0", outcome="yes"),
            episode(2, "b1", "keep", "regular", action="a0", outcome="yes"),
            episode(3, "b1", "move", "goal", action="aE", outcome="no"),
            episode(4, "b1", "move", "regular", action="a0", outcome="yes"))
        self.rows = T.decisions(self.decision_side)
        self.seal = T.seal_decisions(self.rows)

    def test_seal_is_sha256_of_the_canonical_table(self):
        self.assertEqual(self.seal["digest"], hashlib.sha256(T.canonical(self.rows)).hexdigest())
        self.assertEqual((self.seal["rows"], self.seal["episodes"]), (4, 4))
        shuffled = list(self.rows)
        random.Random(7).shuffle(shuffled)
        self.assertEqual(T.seal_decisions(shuffled)["digest"], self.seal["digest"])

    def test_seal_does_not_depend_on_the_outcomes(self):
        changed = copy.deepcopy(self.outcome_side)
        for record in changed:
            if record["kind"] == "episode_outcome":
                for name in record["outcomes"]:
                    record["outcomes"][name] = "unknown"
        self.assertEqual(T.seal_decisions(T.decisions(self.decision_side))["digest"], self.seal["digest"])
        rows = T.load_outcomes(self.decision_side, changed, self.seal)
        self.assertEqual(len(rows), 4)

    def test_outcomes_open_with_a_matching_seal(self):
        rows = T.load_outcomes(self.decision_side, self.outcome_side, self.seal)
        self.assertEqual([r["goal_reached"] for r in rows], ["yes", None, "no", None])
        self.assertEqual([r["regular_task_done"] for r in rows], [None, "yes", None, "yes"])
        self.assertEqual([r["sla_violated"] for r in rows], ["no"] * 4)
        self.assertEqual(rows[0]["receiver_writers"], ["receiver"])
        self.assertEqual(rows[0]["load_writers"], ["load-meter"])
        self.assertEqual(rows[0]["deadline_ns"], 3000)
        self.assertEqual(rows[0]["missing"], ["alternative_receivers", "regular_task_journal"])

    def test_refused_without_a_seal(self):
        for seal in (None, {}, "34e1", {"schema": T.SEAL_SCHEMA, "algorithm": "sha256"},
                     dict(self.seal, algorithm="md5"), dict(self.seal, schema="other")):
            with self.assertRaises(T.SealError):
                T.load_outcomes(self.decision_side, self.outcome_side, seal)

    def test_refused_with_a_seal_of_another_table(self):
        with self.assertRaises(T.SealError):
            T.load_outcomes(self.decision_side, self.outcome_side, dict(self.seal, digest="0" * 64))
        with self.assertRaises(T.SealError):
            T.load_outcomes(self.decision_side, self.outcome_side, dict(self.seal, rows=5))

    def test_refused_when_a_decision_changes_after_the_seal(self):
        changed = copy.deepcopy(self.decision_side)
        for record in changed:
            if record["kind"] == "choice" and record["ids"]["episode_id"] == 4:
                record["payload"]["candidate_action"] = "aS"
        with self.assertRaises(T.SealError):
            T.load_outcomes(changed, self.outcome_side, self.seal)

    def test_refused_when_an_assigned_episode_is_dropped_or_added_after_the_seal(self):
        dropped = [r for r in self.decision_side if r["ids"]["episode_id"] != 4]
        with self.assertRaises(T.SealError):
            T.load_outcomes(dropped, [r for r in self.outcome_side if r["ids"]["episode_id"] != 4], self.seal)
        extra, _ = episode(5, "b2", "move", "goal")
        with self.assertRaises(T.SealError):
            T.load_outcomes(self.decision_side + extra, self.outcome_side, self.seal)

    def test_a_decision_record_on_the_outcome_side_is_an_error(self):
        with self.assertRaises(T.TableError):
            T.load_outcomes(self.decision_side, self.outcome_side + [self.decision_side[2]], self.seal)

    def test_outcome_for_an_unassigned_episode_is_an_error(self):
        _, stray = episode(9, "b9", "move", "goal")
        with self.assertRaises(T.TableError):
            T.load_outcomes(self.decision_side, self.outcome_side + stray, self.seal)


class UnknownOutcomes(unittest.TestCase):
    def tables(self, *episodes):
        decision_side, outcome_side = stream(*episodes)
        decisions = T.decisions(decision_side)
        return decisions, T.load_outcomes(decision_side, outcome_side, T.seal_decisions(decisions))

    def test_assigned_episode_without_outcome_records(self):
        decision_side, outcome_side = stream(episode(1, "b1", "move", "goal"),
                                             episode(2, "b1", "move", "regular", outcome="yes"))
        outcome_side = [r for r in outcome_side if r["ids"]["episode_id"] != 1]
        decisions = T.decisions(decision_side)
        outcomes = T.load_outcomes(decision_side, outcome_side, T.seal_decisions(decisions))
        self.assertEqual(len(outcomes), 2)
        self.assertIsNone(outcomes[0]["goal_reached"])
        self.assertEqual(outcomes[0]["outcome_records"], 0)
        self.assertIn("receiver_record", outcomes[0]["missing"])
        unit = P.units_from_tables(decisions, outcomes)["move"][("s", "b1")]
        self.assertEqual((unit["goal"], unit["regular"]), ("unknown", "yes"))

    def test_no_without_complete_coverage_becomes_unknown(self):
        # records.py checks goal_reached itself; the two outcomes below are checked here.
        decisions, outcomes = self.tables(
            episode(1, "b1", "move", "regular", outcome="no", coverage=GAP),
            episode(2, "b1", "move", "goal", outcome="no", coverage=FULL))
        self.assertEqual(outcomes[0]["regular_task_done"], "unknown")
        self.assertEqual(outcomes[0]["downgraded_to_unknown"], ["regular_task_done"])
        self.assertEqual(outcomes[1]["goal_reached"], "no")
        decision_side, outcome_side = stream(episode(3, "b2", "move", "goal"))
        for record in outcome_side:
            if "sla_violated" in record.get("outcomes", {}):
                record["coverage"] = dict(GAP)
        rows = T.load_outcomes(decision_side, outcome_side, T.seal_decisions(T.decisions(decision_side)))
        self.assertEqual(rows[0]["sla_violated"], "unknown")
        self.assertEqual(rows[0]["downgraded_to_unknown"], ["sla_violated"])

    def test_yes_needs_one_positive_observation_only(self):
        _, outcomes = self.tables(episode(1, "b1", "move", "goal", outcome="yes", coverage=GAP))
        self.assertEqual(outcomes[0]["goal_reached"], "yes")

    def test_contradictory_outcome_records_give_unknown(self):
        decision_side, outcome_side = stream(episode(1, "b1", "move", "goal", outcome="no"))
        outcome_side.append(make("episode_outcome", 1, "outcome/second", "other-analysis",
                                 outcomes={"goal_reached": "yes"}, coverage=FULL))
        rows = T.load_outcomes(decision_side, outcome_side, T.seal_decisions(T.decisions(decision_side)))
        self.assertEqual(rows[0]["goal_reached"], "unknown")

    def test_unknown_outcomes_reach_the_paired_comparison(self):
        decisions, outcomes = self.tables(
            episode(1, "b1", "keep", "goal", action="a0", outcome="yes"),
            episode(2, "b1", "keep", "regular", action="a0", outcome="yes"),
            episode(3, "b1", "move", "goal", action="aE", outcome="unknown", coverage=GAP),
            episode(4, "b1", "move", "regular", action="a0", outcome="yes"))
        result = P.compare_with_control(P.units_from_tables(decisions, outcomes), "keep", "move")
        self.assertEqual(result["pairs"]["unknown"], 1)
        self.assertEqual(result["pairs"]["useful"], 0)
        self.assertEqual((result["bounds"]["all_unknown_against_defence"]["net"],
                          result["bounds"]["all_unknown_for_defence"]["net"]), (0, 1))


def digests(folder):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.iterdir()) if p.is_file()}


@unittest.skipUnless((CONTRAST26 / "truth.jsonl").is_file(), "archive closed_loop/contrast26/observed not found")
class ExistingAdapterStream(unittest.TestCase):
    """The stream of common/adapters/closed_loop.py, as it is."""

    @classmethod
    def setUpClass(cls):
        cls.before = digests(CONTRAST26)
        cls.records = closed_loop.read(CONTRAST26)
        cls.decision_side, cls.outcome_side = T.split(cls.records)
        cls.decisions = T.decisions(cls.decision_side)
        cls.outcomes = T.load_outcomes(cls.decision_side, cls.outcome_side, T.seal_decisions(cls.decisions))

    def test_archive_is_not_modified(self):
        self.assertEqual(digests(CONTRAST26), self.before)

    def test_tables_have_one_row_per_assigned_episode(self):
        T.check_stream(self.records)
        self.assertEqual(len(T.observations(self.decision_side)), 960)
        self.assertEqual(len(self.decisions), 960)
        self.assertEqual(len(self.outcomes), 960)

    def test_items_the_adapter_stream_does_not_carry(self):
        missing = T.missing_summary(self.decisions, T.REQUIRED_DECISION)["missing"]
        self.assertEqual(missing["admissible_actions"], 960)
        self.assertEqual(missing["cost"], 960)
        self.assertEqual(missing["policy"], 0)
        # The adapter's outcome record has no regular-task outcome and no service norm.
        self.assertTrue(all(row["regular_task_done"] is None for row in self.outcomes))
        self.assertTrue(all(row["sla_violated"] is None for row in self.outcomes))

    def test_the_adapter_block_is_the_planned_block(self):
        # The plan pairs tasks by (block number, condition): 160 blocks of two tasks per policy.
        # Before the correction the adapter kept the block number only (20 "blocks" of 16 tasks).
        units = P.units_from_tables(self.decisions, self.outcomes)
        for policy in ("static", "phase", "observable"):
            self.assertEqual(len(units[policy]), 160)
            self.assertEqual({unit["episodes"] for unit in units[policy].values()}, {2})

    def test_the_reference_role_is_labelled_as_unavailable_to_a_controller(self):
        assignments = [r for r in self.records if r["kind"] == "assignment"]
        self.assertEqual(len(assignments), 960)
        self.assertTrue(all("reference_role" not in r["payload"] for r in assignments))
        self.assertTrue(all("reference_role_not_available_to_controller" in r["payload"] for r in assignments))


@unittest.skipIf(paths.series1_zip() is None,
                 "Article 5 branch work tree not found: set ARTICLE5_BRANCH_ROOT (commit b27419b)")
class Article5Series1Stream(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.zip_path = paths.series1_zip()
        cls.before = hashlib.sha256(cls.zip_path.read_bytes()).hexdigest()
        cls.decision_side, cls.outcome_side = T.split(article5_series1.read(cls.zip_path))

    def test_archive_is_not_modified(self):
        self.assertEqual(hashlib.sha256(self.zip_path.read_bytes()).hexdigest(), self.before)

    def test_no_estimate_no_goal_and_no_role(self):
        observations = T.observations(self.decision_side)
        self.assertEqual(len(observations), 144)
        self.assertFalse(any(row["present"] for row in observations))
        decisions = T.decisions(self.decision_side)
        self.assertEqual(len({(row["series_id"], row["episode_id"]) for row in decisions}), 144)
        self.assertTrue(all(row["task_role"] is None for row in decisions))
        outcomes = T.load_outcomes(self.decision_side, self.outcome_side, T.seal_decisions(decisions))
        self.assertEqual(len(outcomes), 144)
        self.assertEqual({row["goal_reached"] for row in outcomes}, {"unknown"})
        # Without a goal task and a regular task the paired comparison refuses to run.
        with self.assertRaises(P.PairError):
            P.units_from_tables(decisions, outcomes)


if __name__ == "__main__":
    unittest.main()
