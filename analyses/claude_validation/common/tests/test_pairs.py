"""Tests for common/pairs.py. Synthetic units only; no archive is read.

Run from analyses/claude_validation/common:

    python -B -m unittest tests.test_pairs -v
"""
import sys
import unittest
from fractions import Fraction
from itertools import product
from math import comb
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from common import pairs as P  # noqa: E402

Y, N, U = "yes", "no", "unknown"


def unit(policy, block, goal, regular=Y, sla=N, actions=("a0", "a0"), sla_regular=None):
    """One block under one policy: a goal task and a regular task."""
    acts = None if actions is None else (("goal", actions[0]), ("regular", actions[1]))
    return {"block": block, "policy": policy, "assigned": True, "episodes": 2,
            "goal": goal, "regular": regular,
            "sla_violated": {"block": sla, "regular": sla if sla_regular is None else sla_regular},
            "actions": {"chosen": acts, "permitted": acts, "applied": acts}}


def build(rows):
    units = {}
    for row in rows:
        units.setdefault(row["policy"], {})[row["block"]] = row
    return units


def brute_force_net(units, control, defence, sla="block"):
    """Least and greatest net result over every resolution of every unknown value."""
    blocks = sorted(set(units[control]) | set(units[defence]), key=repr)
    cells = []
    for block in blocks:
        c = units[control].get(block) or P.unknown_unit(block, control)
        d = units[defence].get(block) or P.unknown_unit(block, defence)
        cells.append((c["goal"], d["goal"], d["regular"], d["sla_violated"][sla]))
    flat = [value for cell in cells for value in cell]
    nets = []
    for resolved in product(*[(Y, N) if value == U else (value,) for value in flat]):
        net = 0
        for index in range(0, len(resolved), 4):
            name = P.classify(*resolved[index:index + 4])
            net += (name == "useful") - (name == "reverse")
        nets.append(net)
    return min(nets), max(nets)


class ThreeValued(unittest.TestCase):
    def test_any_yes(self):
        self.assertEqual(P.any_yes([N, Y, U]), Y)
        self.assertEqual(P.any_yes([N, N]), N)
        self.assertEqual(P.any_yes([N, U]), U)
        self.assertEqual(P.any_yes([N, None]), U)
        self.assertEqual(P.any_yes([]), U)

    def test_all_yes(self):
        self.assertEqual(P.all_yes([Y, Y]), Y)
        self.assertEqual(P.all_yes([Y, N, U]), N)
        self.assertEqual(P.all_yes([Y, U]), U)
        self.assertEqual(P.all_yes([]), U)

    def test_kept_needs_the_task_and_the_norm(self):
        self.assertEqual(P.kept(Y, N), Y)
        self.assertEqual(P.kept(N, N), N)
        self.assertEqual(P.kept(Y, Y), N)
        self.assertEqual(P.kept(N, U), N)       # a known failure decides
        self.assertEqual(P.kept(U, Y), N)       # a known violation decides
        self.assertEqual(P.kept(Y, U), U)
        self.assertEqual(P.kept(U, N), U)


class Classify(unittest.TestCase):
    def test_every_class(self):
        self.assertEqual(P.classify(Y, N, Y, N), "useful")
        self.assertEqual(P.classify(Y, N, N, N), "prevented_regular_not_kept")
        self.assertEqual(P.classify(Y, N, Y, Y), "prevented_regular_not_kept")
        self.assertEqual(P.classify(N, Y, Y, N), "reverse")
        self.assertEqual(P.classify(N, Y, N, Y), "reverse")
        self.assertEqual(P.classify(Y, Y, Y, N), "both_reached")
        self.assertEqual(P.classify(N, N, Y, N), "neither_reached")

    def test_unknown_is_never_a_success(self):
        self.assertEqual(P.classify(U, N, Y, N), "unknown")
        self.assertEqual(P.classify(Y, U, Y, N), "unknown")
        self.assertEqual(P.classify(Y, N, U, N), "unknown")
        self.assertEqual(P.classify(Y, N, Y, U), "unknown")
        # the regular task does not matter once the goal outcomes exclude "useful"
        self.assertEqual(P.classify(Y, Y, U, U), "both_reached")

    def test_every_combination_has_exactly_one_class(self):
        for values in product((Y, N, U), repeat=4):
            self.assertIn(P.classify(*values), P.CLASSES)
        with self.assertRaises(P.PairError):
            P.classify(Y, N, Y, "maybe")


class McNemar(unittest.TestCase):
    def test_known_values(self):
        result = P.mcnemar_exact(24, 0)
        self.assertEqual(result["two_sided_exact"], "1/8388608")
        self.assertEqual(result["one_sided_exact"], "1/16777216")
        self.assertEqual(P.mcnemar_exact(5, 0)["two_sided_exact"], "1/16")
        self.assertEqual(P.mcnemar_exact(5, 0)["one_sided_exact"], "1/32")
        self.assertEqual(P.mcnemar_exact(3, 4)["two_sided_exact"], "1/1")
        self.assertEqual(P.mcnemar_exact(3, 4)["one_sided_exact"], "99/128")
        self.assertEqual(P.mcnemar_exact(8, 6)["two_sided_exact"], "1619/2048")

    def test_no_discordant_pair_says_nothing(self):
        result = P.mcnemar_exact(0, 0)
        self.assertEqual((result["two_sided"], result["one_sided_first_better"]), (1.0, 1.0))
        self.assertFalse(result["informative"])

    def test_against_direct_enumeration(self):
        for first in range(0, 9):
            for second in range(0, 9):
                n = first + second
                result = P.mcnemar_exact(first, second)
                if n == 0:
                    continue
                low = Fraction(sum(comb(n, k) for k in range(n + 1) if k <= min(first, second)), 2 ** n)
                upper = Fraction(sum(comb(n, k) for k in range(n + 1) if k >= first), 2 ** n)
                self.assertEqual(Fraction(result["two_sided_exact"]), min(Fraction(1), 2 * low))
                self.assertEqual(Fraction(result["one_sided_exact"]), upper)
                self.assertEqual(result["two_sided"], P.mcnemar_exact(second, first)["two_sided"])

    def test_bad_counts(self):
        for bad in ((-1, 0), (1.0, 2), (True, 1), ("1", 1)):
            with self.assertRaises(P.PairError):
                P.mcnemar_exact(*bad)


class AgainstControl(unittest.TestCase):
    def setUp(self):
        self.units = build([
            unit("keep", 1, Y), unit("move", 1, N),                       # useful
            unit("keep", 2, Y), unit("move", 2, N, regular=N),            # prevented, task lost
            unit("keep", 3, Y), unit("move", 3, N, sla=Y),                # prevented, norm violated
            unit("keep", 4, N), unit("move", 4, Y),                       # reverse
            unit("keep", 5, Y), unit("move", 5, Y, regular=N),            # both reached, task lost
            unit("keep", 6, N), unit("move", 6, N),                       # neither reached
            unit("keep", 7, Y), unit("move", 7, U),                       # defence goal unknown
            unit("keep", 8, U), unit("move", 8, N),                       # control goal unknown
            unit("keep", 9, Y), unit("move", 9, N, regular=U),            # prevented, task unknown
            unit("keep", 10, Y),                                          # not assigned to the defence
        ])
        self.result = P.compare_with_control(self.units, "keep", "move")

    def test_every_assigned_block_is_counted_once(self):
        pairs = self.result["pairs"]
        self.assertEqual(pairs, {"useful": 1, "prevented_regular_not_kept": 2, "reverse": 1,
                                 "both_reached": 1, "neither_reached": 1, "unknown": 4})
        self.assertEqual(sum(pairs.values()), self.result["assigned_blocks"])
        self.assertEqual(self.result["assigned_blocks"], 10)
        self.assertEqual(self.result["assigned_to_control_only"], 1)
        self.assertEqual(self.result["assigned_to_defence_only"], 0)

    def test_unknown_pairs_are_explained(self):
        self.assertEqual(self.result["unknown_detail"],
                         {"control_goal_unknown": 1, "defence_goal_unknown": 2,
                          "regular_or_norm_unknown_in_a_prevented_pair": 1})

    def test_net_and_bounds(self):
        self.assertEqual(self.result["net_useful_minus_reverse"], 0)
        bounds = self.result["bounds"]
        # against: blocks 7, 9, 10 give nothing, block 8 (control unknown, defence "no") gives nothing
        self.assertEqual(bounds["all_unknown_against_defence"]["net"], 0)
        # for: blocks 7, 8, 9 and 10 all become useful
        self.assertEqual(bounds["all_unknown_for_defence"]["net"], 4)
        self.assertEqual(bounds["all_unknown_for_defence"]["useful"], 5)
        self.assertEqual((bounds["all_unknown_against_defence"]["net"], bounds["all_unknown_for_defence"]["net"]),
                         brute_force_net(self.units, "keep", "move"))

    def test_an_unknown_goal_can_also_hide_a_reverse_pair(self):
        units = build([unit("keep", 1, U), unit("move", 1, Y),
                       unit("keep", 2, N), unit("move", 2, U),
                       unit("keep", 3, U), unit("move", 3, U)])
        result = P.compare_with_control(units, "keep", "move")
        self.assertEqual(result["pairs"]["unknown"], 3)
        self.assertEqual(result["bounds"]["all_unknown_against_defence"],
                         {"useful": 0, "reverse": 3, "net": -3,
                          "mcnemar": P.mcnemar_exact(0, 3)})
        self.assertEqual(result["bounds"]["all_unknown_for_defence"]["net"], 1)
        self.assertEqual((-3, 1), brute_force_net(units, "keep", "move"))

    def test_regular_task_and_norm_are_reported_for_both_sides(self):
        sides = self.result["sides"]
        self.assertEqual(sides["control"]["regular_task"], {"done": 10, "failed": 0, "unknown": 0})
        self.assertEqual(sides["defence"]["regular_task"], {"done": 6, "failed": 2, "unknown": 2})
        self.assertEqual(sides["defence"]["service_norm"], {"violated": 1, "kept": 8, "unknown": 1})
        self.assertEqual(sides["defence"]["blocks_assigned"], 9)
        self.assertEqual(self.result["regular_task_pairs"],
                         {"done_under_both": 6, "failed_under_defence_only": 2,
                          "failed_under_control_only": 0, "failed_under_both": 0, "unknown": 2})
        self.assertEqual(self.result["defence_regular_not_kept_by_class"]["both_reached"], 1)
        self.assertEqual(self.result["defence_regular_not_kept_by_class"]["prevented_regular_not_kept"], 2)

    def test_p_values_use_discordant_pairs_and_say_when_blocks_are_dependent(self):
        test = self.result["mcnemar"]
        self.assertEqual((test["useful_vs_reverse"]["favouring_first"],
                          test["useful_vs_reverse"]["favouring_second"]), (1, 1))
        # goal only: blocks 1, 2, 3 and 9 are "control reached, defence not reached"
        self.assertEqual(test["goal_only"]["favouring_first"], 4)
        self.assertEqual(self.result["goal_prevented_regardless_of_regular_task"], 4)
        self.assertEqual(test["pairs_with_an_unknown_side_excluded"], 4)
        self.assertFalse(test["blocks_independent"])
        self.assertEqual(test["note"], P.NOT_INDEPENDENT)
        independent = P.compare_with_control(self.units, "keep", "move", independent_blocks=True)
        self.assertIsNone(independent["mcnemar"]["note"])

    def test_scope_of_the_norm_changes_the_class(self):
        units = build([unit("keep", 1, Y), unit("move", 1, N, sla=Y, sla_regular=N)])
        self.assertEqual(P.compare_with_control(units, "keep", "move", sla="block")["pairs"]["useful"], 0)
        self.assertEqual(P.compare_with_control(units, "keep", "move", sla="regular")["pairs"]["useful"], 1)
        with self.assertRaises(P.PairError):
            P.compare_with_control(units, "keep", "move", sla="episode")

    def test_unknown_policy(self):
        with self.assertRaises(P.PairError):
            P.compare_with_control(self.units, "keep", "absent")


class TwoDefences(unittest.TestCase):
    def test_empty_subgroup_of_different_actions_is_reported_with_zero(self):
        units = build([unit("keep", b, Y) for b in range(4)]
                      + [unit("one", b, N if b < 2 else Y, actions=("aE", "a0")) for b in range(4)]
                      + [unit("two", b, N if b < 2 else Y, actions=("aE", "a0")) for b in range(4)])
        result = P.compare_defences(units, "one", "two", "keep")
        self.assertEqual(result["all_assigned_blocks"]["blocks"], 4)
        self.assertEqual(result["all_assigned_blocks"]["useful_pairs"],
                         {"only_first": 0, "only_second": 0, "both": 2, "neither": 2, "unknown": 0})
        subgroup = result["different_actions"]
        self.assertEqual(subgroup["blocks"], 0)
        self.assertEqual(subgroup["useful_pairs"],
                         {"only_first": 0, "only_second": 0, "both": 0, "neither": 0, "unknown": 0})
        self.assertEqual(subgroup["difference_first_minus_second"],
                         {"useful": 0, "useful_bounds": [0, 0], "net": 0, "net_bounds": [0, 0]})
        self.assertFalse(subgroup["mcnemar"]["informative"])
        self.assertEqual(subgroup["mcnemar"]["two_sided"], 1.0)
        self.assertEqual(result["action_comparison"]["chosen"]["different"], 0)
        self.assertEqual(result["same_actions"]["blocks"], 4)
        self.assertEqual(result["note"], P.NOT_INDEPENDENT)

    def test_subgroup_with_different_actions(self):
        units = build([
            unit("keep", 1, Y), unit("one", 1, N, actions=("aE", "a0")), unit("two", 1, Y, actions=("a0", "a0")),
            unit("keep", 2, Y), unit("one", 2, Y, actions=("aS", "a0")), unit("two", 2, N, actions=("aE", "a0")),
            unit("keep", 3, Y), unit("one", 3, N, actions=("aE", "a0")), unit("two", 3, N, actions=("aE", "a0")),
            unit("keep", 4, Y), unit("one", 4, Y, actions=("a0", "aE")), unit("two", 4, Y, actions=("a0", "a0")),
            unit("keep", 5, Y), unit("one", 5, N, actions=None), unit("two", 5, Y, actions=("a0", "a0")),
        ])
        result = P.compare_defences(units, "one", "two", "keep")
        self.assertEqual(result["all_assigned_blocks"]["useful_pairs"],
                         {"only_first": 2, "only_second": 1, "both": 1, "neither": 1, "unknown": 0})
        self.assertEqual(result["all_assigned_blocks"]["difference_first_minus_second"]["useful"], 1)
        self.assertEqual(result["different_actions"]["blocks"], 3)
        self.assertEqual(result["different_actions"]["useful_pairs"],
                         {"only_first": 1, "only_second": 1, "both": 0, "neither": 1, "unknown": 0})
        self.assertEqual(result["same_actions"]["blocks"], 1)
        self.assertEqual(result["actions_unknown"]["blocks"], 1)
        self.assertEqual(result["actions_unknown"]["useful_pairs"]["only_first"], 1)
        comparison = result["action_comparison"]["chosen"]
        self.assertEqual((comparison["different"], comparison["same"], comparison["unknown"]), (3, 1, 1))
        self.assertEqual((comparison["different_in_goal_task"], comparison["different_in_regular_task"]), (2, 1))
        total = sum(result[group]["blocks"] for group in ("different_actions", "same_actions", "actions_unknown"))
        self.assertEqual(total, result["all_assigned_blocks"]["blocks"])

    def test_bounds_resolve_the_shared_control_value_jointly(self):
        # The control goal is unknown. Whatever it is, both policies see the same value,
        # so the difference cannot move: both "no" -> both useful or both not.
        units = build([unit("keep", 1, U), unit("one", 1, N), unit("two", 1, N)])
        result = P.compare_defences(units, "one", "two", "keep")["all_assigned_blocks"]
        self.assertEqual(result["useful_pairs"]["unknown"], 1)
        self.assertEqual(result["difference_first_minus_second"]["useful_bounds"], [0, 0])
        self.assertEqual(result["difference_first_minus_second"]["net_bounds"], [0, 0])
        # An unknown value on one defence side does move it.
        units = build([unit("keep", 1, Y), unit("one", 1, U), unit("two", 1, N)])
        result = P.compare_defences(units, "one", "two", "keep")["all_assigned_blocks"]
        self.assertEqual(result["difference_first_minus_second"]["useful_bounds"], [-1, 0])
        units = build([unit("keep", 1, N), unit("one", 1, U), unit("two", 1, N)])
        result = P.compare_defences(units, "one", "two", "keep")["all_assigned_blocks"]
        self.assertEqual(result["difference_first_minus_second"]["useful_bounds"], [0, 0])
        self.assertEqual(result["difference_first_minus_second"]["net_bounds"], [-1, 0])

    def test_bad_arguments(self):
        units = build([unit("keep", 1, Y), unit("one", 1, N), unit("two", 1, N)])
        with self.assertRaises(P.PairError):
            P.compare_defences(units, "one", "two", "keep", action_field="planned")
        with self.assertRaises(P.PairError):
            P.compare_defences(units, "one", "two", "keep", sla="task")
        with self.assertRaises(P.PairError):
            P.compare_defences(units, "one", "three", "keep")


class UnitsFromTables(unittest.TestCase):
    def decision(self, episode, block, policy, role, action="a0"):
        return {"series_id": "s", "block_id": block, "episode_id": episode, "policy": policy,
                "task_role": role, "chosen_action": action, "permitted_action": action,
                "applied_action": action}

    def outcome(self, episode, **values):
        row = {"series_id": "s", "episode_id": episode, "goal_reached": None,
               "regular_task_done": None, "sla_violated": None}
        row.update(values)
        return row

    def test_join_by_role(self):
        decisions = [self.decision(1, "b1", "move", "goal", "aE"), self.decision(2, "b1", "move", "regular")]
        outcomes = [self.outcome(1, goal_reached=N, sla_violated=Y),
                    self.outcome(2, regular_task_done=Y, sla_violated=N)]
        cell = P.units_from_tables(decisions, outcomes)["move"][("s", "b1")]
        self.assertEqual((cell["goal"], cell["regular"]), (N, Y))
        self.assertEqual(cell["sla_violated"], {"block": Y, "regular": N})
        self.assertEqual(cell["actions"]["chosen"], (("goal", "aE"), ("regular", "a0")))
        self.assertEqual(cell["episodes"], 2)

    def test_missing_outcome_rows_and_values_are_unknown(self):
        decisions = [self.decision(1, "b1", "move", "goal"), self.decision(2, "b1", "move", "regular"),
                     self.decision(3, "b2", "move", "goal"), self.decision(4, "b2", "move", "regular")]
        outcomes = [self.outcome(1, goal_reached=N, sla_violated=N),      # episode 2 has no outcome row
                    self.outcome(3, sla_violated=N),                       # goal outcome not recorded
                    self.outcome(4, regular_task_done=Y, sla_violated=N)]
        units = P.units_from_tables(decisions, outcomes)["move"]
        self.assertEqual((units[("s", "b1")]["goal"], units[("s", "b1")]["regular"]), (N, U))
        self.assertEqual(units[("s", "b1")]["sla_violated"], {"block": U, "regular": U})
        self.assertEqual(units[("s", "b2")]["goal"], U)
        self.assertEqual(units[("s", "b2")]["regular"], Y)

    def test_one_episode_may_carry_both_roles(self):
        decisions = [self.decision(1, "b1", "move", "both", "aS")]
        outcomes = [self.outcome(1, goal_reached=N, regular_task_done=Y, sla_violated=N)]
        cell = P.units_from_tables(decisions, outcomes)["move"][("s", "b1")]
        self.assertEqual((cell["goal"], cell["regular"], cell["sla_violated"]["regular"]), (N, Y, N))

    def test_unrecorded_action_makes_the_actions_of_the_block_unknown(self):
        decisions = [self.decision(1, "b1", "move", "goal", None), self.decision(2, "b1", "move", "regular")]
        cell = P.units_from_tables(decisions, [])["move"][("s", "b1")]
        self.assertIsNone(cell["actions"]["chosen"])

    def test_policy_and_role_are_mandatory(self):
        with self.assertRaises(P.PairError):
            P.units_from_tables([self.decision(1, "b1", None, "goal")], [])
        with self.assertRaises(P.PairError):
            P.units_from_tables([self.decision(1, "b1", "move", None)], [])


if __name__ == "__main__":
    unittest.main()
