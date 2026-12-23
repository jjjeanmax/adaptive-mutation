"""Paired comparison of policies over planned blocks. Standard library only.

Definitions follow claude.MD, section "С чего начать и что считать
доказательством". The unit is one planned block replayed for every policy.

For a defence policy against a control policy, one block falls into exactly
one class:

  useful                      control: goal reached; defence: goal confirmed
                              not reached (complete observation); the regular
                              task under the defence is done and the service
                              norm is not violated
  prevented_regular_not_kept  the same goal outcomes, but the regular task
                              failed or the service norm was violated
  reverse                     control: goal not reached; defence: goal reached
  both_reached, neither_reached
  unknown                     any value needed for the class is unknown

Readings that the assignment does not spell out and that are assumed here
(each is listed in THREE_TABLES.md as a question to Astra):

* "regular task kept within the service norm" is taken under the defence
  policy only; the control side is reported separately;
* a "reverse pair" is control "not reached" with defence "reached";
* the net result is useful minus reverse, in blocks.

Every assigned block stays in the denominator. A block assigned to only one
of the two policies has all values of the other side unknown.

Values are three-valued: "yes", "no", "unknown". ``bounds`` resolves every
unknown value both ways and reports the least and the greatest net result.
The exact McNemar p-values are arithmetic on the discordant counts; they are
a significance statement only if the blocks are independent observations,
which the caller has to establish.
"""
from __future__ import annotations

from collections import Counter
from fractions import Fraction
from itertools import product
from math import comb
from typing import Any, Iterable, Mapping, Sequence

YES, NO, UNKNOWN = "yes", "no", "unknown"
VALUES = (YES, NO, UNKNOWN)
CLASSES = ("useful", "prevented_regular_not_kept", "reverse", "both_reached",
           "neither_reached", "unknown")
SLA_SCOPES = ("block", "regular")
ACTION_FIELDS = ("chosen", "permitted", "applied")
NOT_INDEPENDENT = ("blocks are not shown to be independent observations; the p-values are "
                   "arithmetic on the counts, not a significance statement")


class PairError(ValueError):
    pass


# ----------------------------------------------------------------- three-valued logic

def any_yes(values: Iterable[str | None]) -> str:
    """'yes' if one value is yes; 'no' only if every value is a known no."""
    values = [UNKNOWN if v is None else v for v in values]
    if YES in values:
        return YES
    return NO if values and all(v == NO for v in values) else UNKNOWN


def all_yes(values: Iterable[str | None]) -> str:
    """'no' if one value is no; 'yes' only if every value is a known yes."""
    values = [UNKNOWN if v is None else v for v in values]
    if NO in values:
        return NO
    return YES if values and all(v == YES for v in values) else UNKNOWN


def kept(regular: str, sla_violated: str) -> str:
    """The regular task is done AND the service norm is not violated."""
    if regular == NO or sla_violated == YES:
        return NO
    return YES if regular == YES and sla_violated == NO else UNKNOWN


def classify(control_goal: str, defence_goal: str, regular: str, sla_violated: str) -> str:
    for value in (control_goal, defence_goal, regular, sla_violated):
        if value not in VALUES:
            raise PairError(f"not a three-valued outcome: {value!r}")
    if UNKNOWN in (control_goal, defence_goal):
        return "unknown"
    if control_goal == YES and defence_goal == NO:
        return {YES: "useful", NO: "prevented_regular_not_kept", UNKNOWN: "unknown"}[kept(regular, sla_violated)]
    if control_goal == NO and defence_goal == YES:
        return "reverse"
    return "both_reached" if control_goal == YES else "neither_reached"


# ----------------------------------------------------------------- units

def unknown_unit(block: Any, policy: Any) -> dict[str, Any]:
    return {"block": block, "policy": policy, "assigned": False, "episodes": 0,
            "goal": UNKNOWN, "regular": UNKNOWN,
            "sla_violated": {scope: UNKNOWN for scope in SLA_SCOPES},
            "actions": {field: None for field in ACTION_FIELDS}}


def units_from_tables(decision_rows: Sequence[Mapping[str, Any]],
                      outcome_rows: Sequence[Mapping[str, Any]]) -> dict[Any, dict[Any, dict[str, Any]]]:
    """Join tables 2 and 3 into {policy: {block: unit}}; block = (series_id, block_id).

    goal          'yes' if a goal task of the block reached its goal
    regular       'yes' only if every regular task of the block is done
    sla_violated  per scope: 'block' = all episodes of the block under the
                  policy, 'regular' = the episodes of the regular tasks
    actions       per field, a sorted tuple of (task role, action); None if an
                  action of the block is not recorded
    An episode without an outcome row, or without the outcome its role needs,
    counts as unknown.
    """
    outcomes = {(row["series_id"], row["episode_id"]): row for row in outcome_rows}
    collected: dict[tuple[Any, Any], dict[str, Any]] = {}
    for row in decision_rows:
        policy, role = row.get("policy"), row.get("task_role")
        if policy is None:
            raise PairError(f"episode {row.get('episode_id')} has no policy in the decisions table")
        if role not in ("goal", "regular", "both"):
            raise PairError(f"episode {row.get('episode_id')} has no task role (goal, regular or both)")
        key = (policy, (row["series_id"], row["block_id"]))
        cell = collected.setdefault(key, {"episodes": set(), "goal": [], "regular": [],
                                         "sla_block": [], "sla_regular": [],
                                         "actions": {field: [] for field in ACTION_FIELDS}})
        episode = (row["series_id"], row["episode_id"])
        if episode not in cell["episodes"]:
            cell["episodes"].add(episode)
            outcome = outcomes.get(episode, {})
            if role in ("goal", "both"):
                cell["goal"].append(outcome.get("goal_reached"))
            if role in ("regular", "both"):
                cell["regular"].append(outcome.get("regular_task_done"))
                cell["sla_regular"].append(outcome.get("sla_violated"))
            cell["sla_block"].append(outcome.get("sla_violated"))
        for field in ACTION_FIELDS:
            cell["actions"][field].append((role, row.get(field + "_action")))
    units: dict[Any, dict[Any, dict[str, Any]]] = {}
    for (policy, block), cell in collected.items():
        actions = {}
        for field in ACTION_FIELDS:
            pairs = cell["actions"][field]
            actions[field] = None if any(a is None for _, a in pairs) else tuple(sorted(pairs))
        units.setdefault(policy, {})[block] = {
            "block": block, "policy": policy, "assigned": True, "episodes": len(cell["episodes"]),
            "goal": any_yes(cell["goal"]), "regular": all_yes(cell["regular"]),
            "sla_violated": {"block": any_yes(cell["sla_block"]), "regular": any_yes(cell["sla_regular"])},
            "actions": actions}
    return units


def _unit(units: Mapping[Any, Mapping[Any, Mapping[str, Any]]], policy: Any, block: Any) -> Mapping[str, Any]:
    return units.get(policy, {}).get(block) or unknown_unit(block, policy)


def _blocks(units: Mapping[Any, Mapping[Any, Any]], policies: Sequence[Any]) -> list[Any]:
    for policy in policies:
        if policy not in units:
            raise PairError(f"policy {policy!r} has no assigned block")
    found = set()
    for policy in policies:
        found.update(units[policy])
    return sorted(found, key=repr)


# ----------------------------------------------------------------- exact test

def mcnemar_exact(first: int, second: int) -> dict[str, Any]:
    """Exact McNemar test from the two discordant counts.

    ``first`` discordant pairs favour the first policy, ``second`` the second.
    Under the null hypothesis the number favouring the first is Binomial(n, 1/2).
    two_sided = min(1, 2 * P(X <= min(first, second)));
    one_sided = P(X >= first), the alternative "the first policy is better".
    With no discordant pair both p-values equal 1: the test says nothing.
    """
    if type(first) is not int or type(second) is not int or first < 0 or second < 0:
        raise PairError("discordant counts must be non-negative integers")
    n = first + second
    if n == 0:
        two = one = Fraction(1)
    else:
        lower = sum(comb(n, k) for k in range(0, min(first, second) + 1))
        two = min(Fraction(1), Fraction(2 * lower, 2 ** n))
        one = Fraction(sum(comb(n, k) for k in range(first, n + 1)), 2 ** n)
    return {"favouring_first": first, "favouring_second": second, "discordant": n,
            "two_sided": float(two), "two_sided_exact": f"{two.numerator}/{two.denominator}",
            "one_sided_first_better": float(one),
            "one_sided_exact": f"{one.numerator}/{one.denominator}",
            "informative": n > 0}


# ----------------------------------------------------------------- bounds

def _resolutions(*values: str):
    """Every way to replace the unknown values by yes or no."""
    return product(*[(YES, NO) if value == UNKNOWN else (value,) for value in values])


def _score(control_goal: str, defence_goal: str, regular: str, sla_violated: str) -> int:
    """+1 for a useful pair, -1 for a reverse pair, 0 otherwise (all values known)."""
    return {"useful": 1, "reverse": -1}.get(classify(control_goal, defence_goal, regular, sla_violated), 0)


def _pair_extremes(control: Mapping[str, Any], defence: Mapping[str, Any], sla: str) -> tuple[int, int]:
    scores = [_score(*values) for values in
              _resolutions(control["goal"], defence["goal"], defence["regular"], defence["sla_violated"][sla])]
    return min(scores), max(scores)


def _side(units, policy, blocks, sla) -> dict[str, Any]:
    regular = Counter(_unit(units, policy, b)["regular"] for b in blocks)
    violated = Counter(_unit(units, policy, b)["sla_violated"][sla] for b in blocks)
    goal = Counter(_unit(units, policy, b)["goal"] for b in blocks)
    return {"policy": policy, "blocks": len(blocks),
            "blocks_assigned": sum(_unit(units, policy, b)["assigned"] for b in blocks),
            "goal": {"reached": goal[YES], "not_reached": goal[NO], "unknown": goal[UNKNOWN]},
            "regular_task": {"done": regular[YES], "failed": regular[NO], "unknown": regular[UNKNOWN]},
            "service_norm": {"violated": violated[YES], "kept": violated[NO], "unknown": violated[UNKNOWN]}}


def compare_with_control(units: Mapping[Any, Mapping[Any, Mapping[str, Any]]], control: Any, defence: Any,
                         *, sla: str = "block", blocks: Sequence[Any] | None = None,
                         independent_blocks: bool = False) -> dict[str, Any]:
    """A defence policy against a control policy over all assigned blocks."""
    if sla not in SLA_SCOPES:
        raise PairError("sla must be 'block' or 'regular'")
    if blocks is None:
        blocks = _blocks(units, (control, defence))
    classes = Counter()
    unknown_detail = Counter()
    regular_pairs = Counter()
    not_kept, kept_unknown = Counter(), Counter()
    low = high = 0
    low_parts, high_parts = Counter(), Counter()
    for block in blocks:
        c, d = _unit(units, control, block), _unit(units, defence, block)
        name = classify(c["goal"], d["goal"], d["regular"], d["sla_violated"][sla])
        classes[name] += 1
        state = kept(d["regular"], d["sla_violated"][sla])
        not_kept[name] += state == NO
        kept_unknown[name] += state == UNKNOWN
        if name == "unknown":
            unknown_detail["control_goal_unknown"] += c["goal"] == UNKNOWN
            unknown_detail["defence_goal_unknown"] += d["goal"] == UNKNOWN
            unknown_detail["regular_or_norm_unknown_in_a_prevented_pair"] += (
                c["goal"] == YES and d["goal"] == NO)
        least, greatest = _pair_extremes(c, d, sla)
        low, high = low + least, high + greatest
        low_parts[least] += 1
        high_parts[greatest] += 1
        if UNKNOWN in (c["regular"], d["regular"]):
            regular_pairs["unknown"] += 1
        else:
            regular_pairs[{(YES, YES): "done_under_both", (YES, NO): "failed_under_defence_only",
                           (NO, YES): "failed_under_control_only",
                           (NO, NO): "failed_under_both"}[c["regular"], d["regular"]]] += 1
    pairs = {name: classes[name] for name in CLASSES}
    prevented_any = sum(1 for block in blocks
                        if _unit(units, control, block)["goal"] == YES
                        and _unit(units, defence, block)["goal"] == NO)
    out = {
        "control": control, "defence": defence, "sla_scope": sla,
        "assigned_blocks": len(blocks),
        "assigned_to_control_only": sum(_unit(units, control, b)["assigned"]
                                        and not _unit(units, defence, b)["assigned"] for b in blocks),
        "assigned_to_defence_only": sum(_unit(units, defence, b)["assigned"]
                                        and not _unit(units, control, b)["assigned"] for b in blocks),
        "pairs": pairs,
        "unknown_detail": {name: unknown_detail[name] for name in
                           ("control_goal_unknown", "defence_goal_unknown",
                            "regular_or_norm_unknown_in_a_prevented_pair")},
        "goal_prevented_regardless_of_regular_task": prevented_any,
        "net_useful_minus_reverse": pairs["useful"] - pairs["reverse"],
        "bounds": {
            "all_unknown_against_defence": {"useful": low_parts[1], "reverse": low_parts[-1], "net": low},
            "all_unknown_for_defence": {"useful": high_parts[1], "reverse": high_parts[-1], "net": high}},
        "sides": {"control": _side(units, control, blocks, sla), "defence": _side(units, defence, blocks, sla)},
        "regular_task_pairs": {name: regular_pairs[name] for name in
                               ("done_under_both", "failed_under_defence_only",
                                "failed_under_control_only", "failed_under_both", "unknown")},
        # Blocks where the regular task failed or the norm was violated under
        # the defence, by class. Outside "prevented_regular_not_kept" this is
        # harm without a prevented goal.
        "defence_regular_not_kept_by_class": {name: not_kept[name] for name in CLASSES},
        "defence_regular_unknown_by_class": {name: kept_unknown[name] for name in CLASSES},
        "mcnemar": {
            "useful_vs_reverse": mcnemar_exact(pairs["useful"], pairs["reverse"]),
            "goal_only": mcnemar_exact(prevented_any, pairs["reverse"]),
            "pairs_with_an_unknown_side_excluded": pairs["unknown"],
            "blocks_independent": bool(independent_blocks),
            "note": None if independent_blocks else NOT_INDEPENDENT},
    }
    out["bounds"]["all_unknown_against_defence"]["mcnemar"] = mcnemar_exact(low_parts[1], low_parts[-1])
    out["bounds"]["all_unknown_for_defence"]["mcnemar"] = mcnemar_exact(high_parts[1], high_parts[-1])
    return out


# ----------------------------------------------------------------- two defence policies

def _status(control: Mapping[str, Any], defence: Mapping[str, Any], sla: str) -> str:
    name = classify(control["goal"], defence["goal"], defence["regular"], defence["sla_violated"][sla])
    return name if name in ("useful", "unknown") else "not_useful"


def _two_way(units, first, second, control, blocks, sla) -> dict[str, Any]:
    table = Counter()
    low_useful = high_useful = low_net = high_net = 0
    for block in blocks:
        c, a, b = (_unit(units, policy, block) for policy in (control, first, second))
        left, right = _status(c, a, sla), _status(c, b, sla)
        if "unknown" in (left, right):
            table["unknown"] += 1
        elif left == right:
            table["both" if left == "useful" else "neither"] += 1
        else:
            table["only_first" if left == "useful" else "only_second"] += 1
        # The control value of a block is shared by both comparisons, so the
        # unknown values are resolved jointly.
        useful_diffs, net_diffs = [], []
        for cg, ag, ar, as_, bg, br, bs in _resolutions(
                c["goal"], a["goal"], a["regular"], a["sla_violated"][sla],
                b["goal"], b["regular"], b["sla_violated"][sla]):
            sa, sb = _score(cg, ag, ar, as_), _score(cg, bg, br, bs)
            useful_diffs.append((sa == 1) - (sb == 1))
            net_diffs.append(sa - sb)
        low_useful += min(useful_diffs)
        high_useful += max(useful_diffs)
        low_net += min(net_diffs)
        high_net += max(net_diffs)
    one = compare_with_control(units, control, first, sla=sla, blocks=blocks)
    two = compare_with_control(units, control, second, sla=sla, blocks=blocks)
    per_policy = {side: {"pairs": result["pairs"], "net": result["net_useful_minus_reverse"],
                         "regular_task": result["sides"]["defence"]["regular_task"],
                         "service_norm": result["sides"]["defence"]["service_norm"]}
                  for side, result in (("first", one), ("second", two))}
    useful_difference = one["pairs"]["useful"] - two["pairs"]["useful"]
    net_difference = one["net_useful_minus_reverse"] - two["net_useful_minus_reverse"]
    return {"blocks": len(blocks),
            "useful_pairs": {name: table[name] for name in ("only_first", "only_second", "both", "neither", "unknown")},
            "per_policy_against_control": per_policy,
            "difference_first_minus_second": {
                "useful": useful_difference, "useful_bounds": [low_useful, high_useful],
                "net": net_difference, "net_bounds": [low_net, high_net]},
            "mcnemar": mcnemar_exact(table["only_first"], table["only_second"])}


def compare_defences(units: Mapping[Any, Mapping[Any, Mapping[str, Any]]], first: Any, second: Any,
                     control: Any, *, sla: str = "block", action_field: str = "chosen",
                     independent_blocks: bool = False) -> dict[str, Any]:
    """Two defence policies, each judged against the same control.

    The difference is taken over all assigned blocks, and separately over the
    blocks where the two policies chose different actions. That subgroup is
    always reported, also when it is empty.
    """
    if sla not in SLA_SCOPES:
        raise PairError("sla must be 'block' or 'regular'")
    if action_field not in ACTION_FIELDS:
        raise PairError("action_field must be one of " + ", ".join(ACTION_FIELDS))
    blocks = _blocks(units, (control, first, second))
    groups: dict[str, list] = {"different_actions": [], "same_actions": [], "actions_unknown": []}
    differing = {field: Counter() for field in ACTION_FIELDS}
    for block in blocks:
        a, b = _unit(units, first, block), _unit(units, second, block)
        for field in ACTION_FIELDS:
            left, right = a["actions"][field], b["actions"][field]
            state = "unknown" if left is None or right is None else ("different" if left != right else "same")
            differing[field][state] += 1
            if state == "different":
                for role in sorted({r for r, _ in left} | {r for r, _ in right}):
                    if (sorted(x for r, x in left if r == role)
                            != sorted(x for r, x in right if r == role)):
                        differing[field]["different_in_" + role + "_task"] += 1
            if field == action_field:
                groups[{"different": "different_actions", "same": "same_actions",
                        "unknown": "actions_unknown"}[state]].append(block)
    return {
        "first": first, "second": second, "control": control, "sla_scope": sla,
        "action_field": action_field,
        "action_comparison": {field: {name: differing[field][name] for name in
                                      ("different", "same", "unknown", "different_in_goal_task",
                                       "different_in_regular_task", "different_in_both_task")}
                              for field in ACTION_FIELDS},
        "all_assigned_blocks": _two_way(units, first, second, control, blocks, sla),
        "different_actions": _two_way(units, first, second, control, groups["different_actions"], sla),
        "same_actions": _two_way(units, first, second, control, groups["same_actions"], sla),
        "actions_unknown": _two_way(units, first, second, control, groups["actions_unknown"], sla),
        "blocks_independent": bool(independent_blocks),
        "note": None if independent_blocks else NOT_INDEPENDENT,
    }
