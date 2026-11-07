"""Main-series mechanics of run_r04_pilot (R04_DESIGN, section 8): N blocks and the registered stopping rule.

- the default two-block plan of the pilots is reproduced entry by entry;
- more blocks come in shuffled/reversed pairs with distinct seeds;
- the stopping rule counts discordant families of the registered contrast without regard to direction and only
  where both policies have a defined relevance; collection stops after the first completed block meeting it;
- verify audits that exactly that happened; an end-to-end run on the real loopback testbed stops after one block.
"""
import json
import random
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import run_r04_pilot as pilot  # noqa: E402


def old_two_block_plan(p):
    """The plan builder of the pilots r04-1 / r04-2 (two blocks: one shuffled order and its reverse)."""
    block = [(case["id"], policy) for case in p["cases"] for policy in p["policies"]]
    random.Random(p["order_seed"]).shuffle(block)
    entries = []
    for rep, order in enumerate((block, list(reversed(block)))):
        for case_id, policy in order:
            case_index = next(i for i, c in enumerate(p["cases"]) if c["id"] == case_id)
            entries.append({"run_id": f"{len(entries)+1:03d}_{case_id}_{policy}_b{rep}", "case_id": case_id,
                            "policy": policy, "block": rep, "seed": p["order_seed"] + 100*rep + case_index})
    return entries


def row(case, block, policy, relevant):
    return {"case": case, "block": block, "policy": policy, "relevant": relevant}


def rows_for(plan, blocks, relevance=None):
    """Synthetic rows for the plan entries of the given blocks: PI_phase relevant, Prule not, others undefined."""
    relevance = relevance or {"PI_phase": True, "Prule": False}
    return [row(s["case_id"], s["block"], s["policy"], relevance.get(s["policy"])) for s in plan if s["block"] in blocks]


class PlanTests(unittest.TestCase):
    def test_default_plan_is_the_pilot_plan(self):
        p = pilot.protocol()
        self.assertEqual((p["blocks"], p["stopping_rule"]), (2, None))
        plan = pilot.make_plan(p)
        self.assertEqual(plan, old_two_block_plan(p))
        self.assertEqual(len(plan), 2 * len(pilot.CASES) * len(pilot.POLICIES))

    def test_more_blocks_come_in_shuffled_reversed_pairs(self):
        p = pilot.protocol(blocks=4)
        plan = pilot.make_plan(p)
        self.assertEqual(len(plan), 4 * len(pilot.CASES) * len(pilot.POLICIES))
        seq = {k: [(s["case_id"], s["policy"]) for s in plan if s["block"] == k] for k in range(4)}
        self.assertEqual(seq[1], list(reversed(seq[0])))
        self.assertEqual(seq[3], list(reversed(seq[2])))
        self.assertNotEqual(seq[2], seq[0])
        self.assertEqual(sorted(seq[2]), sorted(seq[0]))
        self.assertEqual(len({s["run_id"] for s in plan}), len(plan))
        # one seed per family (block, case), shared by its policies: the oracle draws are identical across policies
        self.assertEqual(len({s["seed"] for s in plan}), 4 * len(pilot.CASES))
        self.assertEqual(len({(s["block"], s["case_id"], s["seed"]) for s in plan}), 4 * len(pilot.CASES))
        self.assertEqual(len(pilot.make_plan(pilot.protocol(blocks=3))), 3 * len(pilot.CASES) * len(pilot.POLICIES))

    def test_protocol_validation_and_rule_record(self):
        with self.assertRaises(ValueError):
            pilot.protocol(blocks=0)
        with self.assertRaises(ValueError):
            pilot.protocol(stop_discordant=0)
        with self.assertRaises(ValueError):
            pilot.protocol(stop_discordant=40, stop_contrast=("PI_phase", "PI_phase"))
        with self.assertRaises(ValueError):
            pilot.protocol(stop_discordant=40, stop_contrast=("PI_phase", "Pnope"))
        rule = pilot.protocol(blocks=40, stop_discordant=40)["stopping_rule"]
        self.assertEqual((rule["contrast"], rule["discordant_pairs"], rule["max_blocks"], rule["direction_blind"]),
                         (["PI_phase", "Prule"], 40, 40, True))


class StoppingRuleTests(unittest.TestCase):
    def test_discordant_pairs_are_direction_blind_and_need_defined_relevance_on_both_sides(self):
        rows = [row("C2", 0, "PI_phase", True), row("C2", 0, "Prule", False),      # (1,0)
                row("C3", 0, "PI_phase", False), row("C3", 0, "Prule", True),      # (0,1) counts as well
                row("C5", 0, "PI_phase", None), row("C5", 0, "Prule", True),       # undefined: not a pair
                row("C7", 0, "PI_phase", True),                                    # competitor missing
                row("C1", 0, "PI_phase", True), row("C1", 0, "Prule", True)]       # concordant
        self.assertEqual(pilot.discordant_pairs(rows, "PI_phase", "Prule"), 2)
        self.assertEqual(pilot.discordant_pairs(rows, "PI_phase", "Pstate"), 0)

    def test_rule_met_after_the_first_block_reaching_the_count(self):
        p = pilot.protocol(blocks=3, stop_discordant=2)
        b0 = [row("C2", 0, "PI_phase", True), row("C2", 0, "Prule", False)]
        b1 = [row("C2", 1, "PI_phase", True), row("C2", 1, "Prule", False)]
        self.assertIsNone(pilot.rule_met_after_block(p, b0))
        self.assertEqual(pilot.rule_met_after_block(p, b0 + b1), 1)
        self.assertIsNone(pilot.rule_met_after_block(pilot.protocol(blocks=3), b0 + b1))

    def test_audit_accepts_a_stop_after_the_first_block_meeting_the_rule(self):
        p = pilot.protocol(blocks=3, stop_discordant=1)
        plan = pilot.make_plan(p)
        rows = rows_for(plan, {0})
        issues, info = pilot.audit_stopping(p, plan, [s["run_id"] for s in plan if s["block"] == 0], rows)
        self.assertEqual(issues, [])
        self.assertEqual((info["met_after_block"], info["blocks_executed"], info["episodes_executed"], info["stopped_by_rule"]),
                         (0, 1, len(plan) // 3, True))
        self.assertEqual(len(info["planned_not_run"]), 2 * len(plan) // 3)

    def test_audit_flags_every_deviation(self):
        p = pilot.protocol(blocks=3, stop_discordant=1)
        plan = pilot.make_plan(p)
        ids = lambda blocks: [s["run_id"] for s in plan if s["block"] in blocks]  # noqa: E731
        half = ids({0}) + ids({1})[: len(ids({1})) // 2]
        issues, _ = pilot.audit_stopping(p, plan, half, rows_for(plan, {0}) + rows_for(plan, {1})[: len(ids({1})) // 2])
        self.assertIn(["plan", "stop_not_at_the_first_block_meeting_the_rule"], issues)
        issues, _ = pilot.audit_stopping(p, plan, ids({0}), rows_for(plan, {0}, {"PI_phase": None, "Prule": None}))
        self.assertIn(["plan", "stopped_before_the_rule_was_met"], issues)
        issues, _ = pilot.audit_stopping(p, plan, ids({0, 1, 2}), rows_for(plan, {0, 1, 2}))
        self.assertIn(["plan", "collection_continued_after_the_rule_was_met"], issues)
        issues, _ = pilot.audit_stopping(p, plan, ids({0})[1:], rows_for(plan, {0})[1:])
        self.assertIn(["plan", "executed_episodes_not_a_prefix_of_the_plan"], issues)
        q = pilot.protocol(blocks=3)
        issues, _ = pilot.audit_stopping(q, plan, ids({0}), rows_for(plan, {0}))
        self.assertIn(["plan", "episodes_not_run_without_a_stopping_rule"], issues)

    def test_full_run_without_a_rule_audits_clean(self):
        p = pilot.protocol()
        plan = pilot.make_plan(p)
        issues, info = pilot.audit_stopping(p, plan, [s["run_id"] for s in plan], rows_for(plan, {0, 1}))
        self.assertEqual(issues, [])
        self.assertEqual((info["stopped_by_rule"], info["planned_not_run"], info["discordant_pairs"]), (False, [], None))


class EndToEndStopTests(unittest.TestCase):
    """One case (C7) and two policies on the real loopback testbed: PI_phase mutates the unused R1 acquisition (aS,
    confirmable by 404 on every platform), Pstate acts by its q1 table; the pair is discordant, so a three-block
    series with stop_discordant=1 must stop after block 0 and verify must accept exactly that."""

    def test_series_stops_after_the_first_block_and_verifies(self):
        c7 = next(c for c in pilot.CASES if c["id"] == "C7_discovery_unused")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(pilot, "CASES", (c7,)), \
                mock.patch.object(pilot, "POLICIES", ("PI_phase", "Pstate")):
            out = Path(tmp) / "series"
            pilot.freeze(out, blocks=3, stop_discordant=1, stop_contrast=("PI_phase", "Pstate"))
            plan = pilot.read(out / "plan.json")
            self.assertEqual(len(plan), 6)
            pilot.collect(out)
            done = pilot.read(out / "collection_complete.json")
            self.assertEqual((done["episodes"], done["stopped_by_rule"], done["rule_met_after_block"]), (2, True, 0))
            self.assertEqual(len(list((out / "runs").glob("*.json"))), 2)
            pilot.verify(out)
            summary = pilot.read(out / "summary.json")
            self.assertEqual(summary["verification_issues"], [])
            stopping = summary["stopping"]
            self.assertEqual((stopping["stopped_by_rule"], stopping["met_after_block"], stopping["episodes_executed"],
                              len(stopping["planned_not_run"]), stopping["discordant_pairs"]), (True, 0, 2, 4, 1))
            self.assertEqual(summary["paired_relevance_PI_phase_minus_Pstate"]["(1,0)"], 1)
            self.assertEqual(json.loads((out / "protocol.json").read_text(encoding="utf-8"))["blocks"], 3)
            self.assertEqual(summary["run_files"], {"planned": 6, "executed": 2, "present": 2, "unplanned": []})
            # an unplanned file in runs/ is a discrepancy of verify, never an extra record (third review round)
            copy = Path(tmp) / "series_extra"
            shutil.copytree(out, copy)
            (copy / "summary.json").unlink()
            (copy / "runs" / "999_unplanned_extra_episode.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                pilot.verify(copy)
            extra = pilot.read(copy / "summary.json")
            self.assertIn(["runs", "unplanned_run_file:999_unplanned_extra_episode.json"], extra["verification_issues"])
            self.assertEqual(extra["run_files"]["unplanned"], ["999_unplanned_extra_episode.json"])
            self.assertEqual(extra["episodes"], 2)


if __name__ == "__main__":
    unittest.main()
