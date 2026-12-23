"""A second, independent model of the final admission, and its comparison with model/.

EVIDENCE KIND: MODEL. Nothing here is a measurement.

The model below was written during the cross-check from the verbal definition
of the four variants, without using model/admission_model.py (adapted from the
second-pass scripts my_model.py and compare_models.py; the logic of the
transitions is kept, the code is tidied and the paths are resolved relative to
this file). It covers four scenarios:

    change    the task version changes between check and use;
    dup       the network delivers the command twice;
    reorder   two decisions of one task, the network may swap the commands;
    parallel  two tasks decide on one resource.

Two questions are answered.

1. Do the two models reach the same final outcomes? For each of 4 scenarios x
   4 variants the multiset of final outcomes (applications in order with their
   stale flag, the answers the coordinator received, the final resource
   version) is compared: ``cells_with_equal_outcomes`` of ``cells_compared``.
2. Do the COUNTS of interleavings depend on how finely events are cut, while
   the answers "harm possible / impossible" do not? The model is run with three
   treatments of acknowledgements: ``fifo`` (separate events, delivered in
   order), ``free`` (separate events, any order), ``none`` (no separate event).

The counts are stored as a record of the enumeration only. They are not
probabilities and must not be compared, divided or summed.

Usage:
    python -B independent_model.py [--write]
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
STORED = HERE / "independent_model.json"
sys.path.insert(0, str(HERE.parent / "model"))
import admission_model as M  # noqa: E402

SCENARIOS = {  # name here -> (decisions, name of the same scenario in model/admission_model.py)
    "change": ((("D1", "T1"),), "task_change"),
    "dup": ((("D1", "T1"),), "duplicate"),
    "reorder": ((("D1", "T1"), ("D2", "T1")), "reorder"),
    "parallel": ((("D1", "T1"), ("D2", "T2")), "parallel"),
}
VARIANTS = ("a", "b", "c", "d")
ACK_TREATMENTS = ("fifo", "free", "none")
HARMS = ("stale_applied", "same_decision_twice", "two_decisions_one_resource_version", "live_without_action")
# the same four harms under the names used by model/admission_model.py
SAME_HARM_IN_FIRST_MODEL = {"stale_applied": "stale_apply", "same_decision_twice": "same_decision_twice",
                            "two_decisions_one_resource_version": "two_decisions_one_version",
                            "live_without_action": "live_refused"}


def explore(scenario: str, variant: str, acks: str = "fifo") -> dict:
    """Enumerate every maximal order of events of one scenario under one variant."""
    decisions = SCENARIOS[scenario][0]
    start = dict(tv={"T1": 1, "T2": 1}, gen={"T1": 1, "T2": 1}, rv=1, changed=False, dupped=False,
                 dec={name: dict(task=task, stage="new", seen=None) for name, task in decisions},
                 net=[], ackq=[], got={name: [] for name, _ in decisions}, apps=[], reg={})

    def copy(s):
        return dict(tv=dict(s["tv"]), gen=dict(s["gen"]), rv=s["rv"], changed=s["changed"], dupped=s["dupped"],
                    dec={k: dict(v) for k, v in s["dec"].items()}, net=list(s["net"]), ackq=list(s["ackq"]),
                    got={k: list(v) for k, v in s["got"].items()}, apps=list(s["apps"]), reg=dict(s["reg"]))

    def distinct_positions(queue):
        seen, positions = set(), []
        for index, item in enumerate(queue):
            if item not in seen:
                seen.add(item)
                positions.append(index)
        return positions

    def moves(s):
        found = []
        for name, _ in decisions:
            d = s["dec"][name]
            if d["stage"] == "new":
                if scenario == "reorder" and name == "D2" and not s["changed"]:
                    continue                      # D2 is the new decision issued after the task changed
                found.append(("prep", name))
            elif d["stage"] == "ready":
                found.append(("send", name))
        if s["net"]:
            swap = scenario in ("reorder", "parallel")
            found.extend(("deliver", i) for i in (distinct_positions(s["net"]) if swap else [0]))
        if acks != "none" and s["ackq"]:
            found.extend(("ack", i) for i in ([0] if acks == "fifo" else distinct_positions(s["ackq"])))
        first = s["dec"]["D1"]
        if scenario == "change" and not s["changed"] and first["stage"] != "new":
            found.append(("change", "T1"))
        if scenario == "reorder" and not s["changed"] and first["stage"] in ("sent", "dropped", "kept"):
            found.append(("change", "T1"))
        if scenario == "dup" and not s["dupped"] and first["stage"] == "sent":
            found.append(("second_copy", "D1"))
        return found

    def basis_current(s, name):
        d = s["dec"][name]
        return (s["tv"][d["task"]], s["rv"]) == d["seen"][:2]

    def do(s, move):
        s = copy(s)
        kind, arg = move
        if kind == "prep":
            d = s["dec"][arg]
            d["seen"] = (s["tv"][d["task"]], s["rv"], s["gen"][d["task"]])
            d["stage"] = "kept" if variant == "d" else "ready"
        elif kind == "send":
            d = s["dec"][arg]
            if variant == "b" and not basis_current(s, arg):
                d["stage"] = "dropped"
            else:
                d["stage"] = "sent"
                s["net"].append(arg)
        elif kind == "deliver":
            name = s["net"].pop(arg)
            d = s["dec"][name]
            if variant == "c" and name in s["reg"]:
                answer = s["reg"][name]
            elif variant == "c" and not basis_current(s, name):
                answer = s["reg"][name] = "no"
            else:
                stale = s["gen"][d["task"]] != d["seen"][2]
                s["apps"].append((name, stale, d["seen"][1]))
                s["rv"] += 1
                answer = "yes"
                if variant == "c":
                    s["reg"][name] = answer
            if acks == "none":
                s["got"][name].append(answer)
            else:
                s["ackq"].append((name, answer))
        elif kind == "ack":
            name, answer = s["ackq"].pop(arg)
            s["got"][name].append(answer)
        elif kind == "change":
            s["tv"][arg] += 1
            s["gen"][arg] += 1
            s["changed"] = True
        elif kind == "second_copy":
            s["net"].append(arg)
            s["dupped"] = True
        return s

    def harms(s):
        found = set()
        if any(stale for _, stale, _ in s["apps"]):
            found.add("stale_applied")
        names = [name for name, _, _ in s["apps"]]
        if len(names) != len(set(names)):
            found.add("same_decision_twice")
        if len({seen for _, _, seen in s["apps"]}) < len(set(names)):
            found.add("two_decisions_one_resource_version")
        for name, d in s["dec"].items():
            if d["stage"] != "new" and s["gen"][d["task"]] == d["seen"][2] and name not in names:
                found.add("live_without_action")
        return found

    outcomes, flags = Counter(), Counter()
    both_first = Counter()   # (both decisions prepared before the first delivery, live_without_action) -> count
    total = 0
    stack = [(start, ())]
    while stack:
        state, trace = stack.pop()
        possible = moves(state)
        if not possible:
            total += 1
            found = harms(state)
            for harm in found:
                flags[harm] += 1
            applications = tuple((name, stale) for name, stale, _ in state["apps"])
            answers = tuple(sorted((name, tuple(sorted(got))) for name, got in state["got"].items()))
            outcomes[repr((applications, answers, state["rv"]))] += 1
            if len(decisions) == 2:
                first_delivery = next((i for i, kind in enumerate(trace) if kind == "deliver"), None)
                last_prep = max(i for i, kind in enumerate(trace) if kind == "prep")
                both = first_delivery is not None and last_prep < first_delivery
                both_first[("both_prepared_before_first_delivery" if both else "otherwise")
                           + ("|live_without_action" if "live_without_action" in found else "|served")] += 1
            continue
        for move in possible:
            stack.append((do(state, move), trace + (move[0],)))
    return {"interleavings": total, "interleavings_with": {harm: flags[harm] for harm in HARMS},
            "possible": {harm: flags[harm] > 0 for harm in HARMS},
            "outcomes": dict(sorted(outcomes.items())),
            "two_decisions_structure": dict(sorted(both_first.items()))}


def first_model_outcomes(scenario_name: str, variant_name: str) -> tuple[Counter, dict]:
    """Final outcomes of model/admission_model.py, driven through its own enabled() and step()."""
    scenario, variant = M.SCENARIO_BY_NAME[scenario_name], M.VARIANTS[variant_name]
    outcomes = Counter()
    stack = [(M.initial(scenario), 0)]
    while stack:
        state, depth = stack.pop()
        actions = M.enabled(state, scenario, variant)
        if not actions:
            applications = tuple((a["d"], a["stale"]) for a in state.applications)
            answers = tuple(sorted((name, tuple(sorted("yes" if x == "applied" else "no" for x in got)))
                                   for name, got in state.acks.items()))
            outcomes[repr((applications, answers, state.rv))] += 1
            continue
        for action in actions:
            stack.append((M.step(state, action, scenario, variant, depth)[0], depth + 1))
    cell = M.explore(scenario, variant_name)
    return outcomes, {harm: cell["possible"][SAME_HARM_IN_FIRST_MODEL[harm]] for harm in HARMS}


def compute() -> dict:
    result: dict = {"schema": "claude_validation.article5.independent_model/1", "evidence_kind": "model",
                    "warning": "counts of interleavings are a record of the enumeration; they are not "
                               "probabilities and must not be compared, divided or summed",
                    "comparison_with_first_model": [], "ack_treatments": {}}
    for scenario, (_, first_name) in SCENARIOS.items():
        for variant in VARIANTS:
            mine = explore(scenario, variant, "fifo")
            theirs, their_possible = first_model_outcomes(first_name, variant)
            result["comparison_with_first_model"].append({
                "scenario": scenario, "scenario_in_first_model": first_name, "variant": variant,
                "interleavings_here": mine["interleavings"], "interleavings_in_first_model": sum(theirs.values()),
                "distinct_outcomes_here": len(mine["outcomes"]), "distinct_outcomes_in_first_model": len(theirs),
                "equal_outcomes_with_multiplicities": mine["outcomes"] == dict(theirs),
                "possible_harms_here": [h for h in HARMS if mine["possible"][h]],
                "possible_harms_in_first_model": [h for h in HARMS if their_possible[h]],
                "equal_possible_harms": mine["possible"] == their_possible})
    rows = result["comparison_with_first_model"]
    result["cells_compared"] = len(rows)
    result["cells_with_equal_outcomes"] = sum(row["equal_outcomes_with_multiplicities"] for row in rows)
    result["cells_with_equal_possible_harms"] = sum(row["equal_possible_harms"] for row in rows)

    stable = 0
    changed_counts = 0
    cells = 0
    for scenario in SCENARIOS:
        for variant in ("a", "b", "c"):
            runs = {acks: explore(scenario, variant, acks) for acks in ACK_TREATMENTS}
            cells += 1
            same_answers = len({json.dumps(run["possible"], sort_keys=True) for run in runs.values()}) == 1
            stable += same_answers
            changed_counts += len({run["interleavings"] for run in runs.values()}) > 1
            result["ack_treatments"][f"{scenario}|{variant}"] = {
                "possible_harms": [h for h in HARMS if runs["fifo"]["possible"][h]],
                "possible_harms_equal_in_all_treatments": same_answers,
                "interleavings": {acks: run["interleavings"] for acks, run in runs.items()},
                "interleavings_with": {acks: {h: n for h, n in run["interleavings_with"].items() if n}
                                       for acks, run in runs.items()},
                "two_decisions_structure_fifo": runs["fifo"]["two_decisions_structure"]}
    result["ack_treatment_cells"] = cells
    result["ack_treatment_cells_with_equal_possible_harms"] = stable
    result["ack_treatment_cells_where_the_number_of_interleavings_changes"] = changed_counts
    result["limits"] = [
        "4 of the 13 scenarios of model/ are modelled a second time; the other 9 are not",
        "both models share the same verbal definitions of the variants and of 'stale'; agreement shows the "
        "absence of an enumeration error, not the adequacy of the definitions",
        "no clock offset, no delays, no re-preparation after a refusal, no execution slot",
    ]
    return result


def stored_form(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rewrite independent_model.json")
    args = parser.parse_args(argv)
    result = compute()
    if args.write:
        STORED.write_text(stored_form(result), encoding="utf-8", newline="\n")
    for row in result["comparison_with_first_model"]:
        print(f"{row['scenario']:9}{row['variant']:3} outcomes equal={row['equal_outcomes_with_multiplicities']!s:5} "
              f"possible harms equal={row['equal_possible_harms']!s:5} {row['possible_harms_here']}")
    print("cells with equal outcomes:", result["cells_with_equal_outcomes"], "of", result["cells_compared"])
    print("cells with equal possible harms:", result["cells_with_equal_possible_harms"], "of", result["cells_compared"])
    for key, row in result["ack_treatments"].items():
        print(f"{key:12} interleavings {row['interleavings']} with harm {row['interleavings_with']}")
    print("possible harms equal in all three treatments:", result["ack_treatment_cells_with_equal_possible_harms"],
          "of", result["ack_treatment_cells"], "; number of interleavings changes in",
          result["ack_treatment_cells_where_the_number_of_interleavings_changes"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
