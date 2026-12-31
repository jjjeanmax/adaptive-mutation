"""Analytical counterexamples and counterfactual histories, no runtime measurements."""
from collections import Counter, defaultdict
from dataclasses import replace
from itertools import product
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture377 import POLICY, REGISTRY, ACCESS, plan, Comparison, TaskPhaseObserver
from workflow_phase_review.task_choice_path import ChoicePath

KEY = ("worker", "session", "attempt", "scope", "clock", "task")
P = replace(POLICY, path_source="work-ledger")
PAIR = ((-1, 0), (1, 0))
ARGS = ((72, 19), (72, 35))
ANCHORS = ((-5, 0, 5), (-4, -1, 3), (-5, -2, 4), (-3, 1, 6))


def path(history, window, **kwargs):
    # Ticks only order the inputs. These are not measurements of elapsed time.
    record = ChoicePath(KEY, P.path_source, "past", 1, 2, history, (window,), -6, 6, True, True)
    return replace(record, **kwargs)


def predict(record, lines=PAIR, args=ARGS, z=0):
    c = 3*((z+1)//3)
    frame = Comparison(KEY, P.source, "current", 3, 4, lines, args, max(-6, c-1), min(6, c+1))
    observer = TaskPhaseObserver(KEY, REGISTRY, selection_policy=P)
    p = observer.decide(5, selection=frame, choice_path=record)
    assert "q0" in p["path_phases"] and len(p["path_phases"]) >= 2
    assert not p["automatic_defender_action_authorized"]
    return p


def compliance():
    counts = defaultdict(Counter)
    paired = Counter()
    for seq in product((0, 1), repeat=4):
        history = tuple((PAIR, bit) for bit in seq)
        for left in (1, 2, 3):
            for right in range(left, 4):
                window = left, right
                record = path(history, window)
                # Independent binary reference: a constant sign in both segments.
                ok = any(len(set(seq[:b])) == len(set(seq[b:])) == 1
                         for b in range(left, right + 1))
                changes = sum(a != b for a, b in zip(seq, seq[1:]))
                alt = {"constant": not changes, "free": True, "one_change": changes <= 1,
                       "first": len(set(seq[:left])) == len(set(seq[left:])) == 1}
                def evaluate(name, value):
                    c = counts[name]
                    c["n"] += 1
                    if value is None:
                        c["unknown"] += 1
                    elif value == ok:
                        c["correct"] += 1
                    elif ok:
                        c["false_conflict"] += 1
                    else:
                        c["missed_conflict"] += 1
                for rule, value in alt.items():
                    evaluate(rule, value)
                for rule, item in (("path", record),
                                   ("wrong_window", replace(record, windows=((4-right, 4-left),))),
                                   ("late", replace(record, available_ns=3))):
                    status = predict(item)["path_status"]
                    if rule == "path":
                        assert (status == "compatible") == ok
                        paired["compatible" if ok else "conflict"] += 1
                        # Both roles have the same visible inputs, including the path.
                        paired["routine_errors_if_conflict_is_incident"] += int(not ok)
                        paired["incident_errors_if_compatible_is_routine"] += int(ok)
                    evaluate(rule, {"compatible": True, "prefix_conflict": False,
                                    "unavailable": None}[status])
                for i in range(4):
                    partial = history[:i] + (None,) + history[i+1:]
                    status = predict(replace(record, history=partial))["path_status"]
                    assert status in {"compatible", "prefix_conflict"}
                    evaluate("lost_" + str(i+1), status == "compatible")
    assert counts["path"]["correct"] == 96
    return dict(rules=dict(counts), paired=dict(paired))


def receipt(anchors, value):
    # Argmin of squared distance. Dropping z^2 gives linear scores.
    best = min(range(len(anchors)), key=lambda i: abs(anchors[i] - value))
    return tuple((2*a, -a*a) for a in anchors), best


def mechanisms():
    groups = defaultdict(Counter)
    seen = set()
    for impl, block, lines, args, z, *_ in plan():
        if (impl, block) in seen:
            continue
        seen.add((impl, block))
        history = tuple(receipt(anchors, v) for anchors, v in zip(ANCHORS, (-z, -z, z, z)))
        record = path(history, (1, 3))
        for mode, value, item in (
                ("cell", z, None), ("path", z, record),
                ("exact_cut", z, path(history, (2, 2))),
                ("lost_last", z, replace(record, history=history[:3]+(None,))),
                ("stale", -z, record), ("reset", -z, replace(record, same_revision=False))):
            answer = predict(item, lines, args, value)
            kinds = answer["path_mechanisms"]
            index = max(range(4), key=lambda i: lines[i][0]*value + lines[i][1])
            truth = 2 if args[index][1] in ACCESS else 1
            base = answer["selection_mechanisms"]
            for group in (mode, mode+"/"+impl, mode+"/kind"+str(truth)):
                c = groups[group]
                c.update(n=1, exact=int(kinds == (truth,)), excluded=int(truth not in kinds),
                         ambiguous=int(len(kinds) > 1),
                         conflict=int(answer["path_status"] == "input_conflict"),
                         extra=int(kinds == (truth,) and len(base) > 1),
                         role_singletons=int(len(answer["path_phases"]) == 1))
    assert len(seen) == 192 and not groups["path"]["excluded"]
    return dict(groups)


def main():
    result = {"compliance": compliance(), "mechanisms": mechanisms()}
    dest = HERE / "results378.json"
    if sys.argv[1:] == ["--write"]:
        with dest.open("x", encoding="utf8", newline="\n") as out:
            json.dump(result, out, sort_keys=True, indent=2)
            out.write("\n")
    else:
        assert json.loads(dest.read_text(encoding="utf8")) == result
    print(result["compliance"])
    for mode, values in result["mechanisms"].items():
        if "/" not in mode:
            print(mode, dict(values))


if __name__ == "__main__":
    main()
