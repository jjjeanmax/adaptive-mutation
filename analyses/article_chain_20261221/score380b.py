"""380B. Role-use ablation on previous synthetic choices. No measurements."""
from collections import Counter, defaultdict
from dataclasses import replace
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture377 import POLICY, ROLES, REGISTRY, ACCESS, Comparison, TaskPhaseObserver, plan
from workflow_phase_review.task_trigger import Basis, Evidence, Change, Dispatches, Launch, Prefix

MODES = ("revision_only", "causes", "unique_dispatch", "token")
PROOFS = ("current", "old", "none", "wrong_current", "late")
KEY = ("actor", "session", "generation", "domain", "clock", "run2/1")
OLD = (*KEY[:5], "run1/1")
PRIOR = Launch("p", "ref", "y", OLD, 3, 5, None, "w", "1", 1)
NOW = Launch("p", "ref", "y", KEY, 10, 11, None, "w", "2", 1)
CHANGES = (Change("a", "x", "y", "pr_merge", 1, 2),
           Change("b", "y", "z", "push", 4, 6),
           Change("c", "z", "y", "force_push", 7, 8))


def decide(mode, proof, previous, complete, role, frame):
    # The unscoped control accepts a task-wide statement even if the
    # adapter used the wrong prior change to populate that statement.
    base = mode == "revision_only"
    obs = TaskPhaseObserver(KEY, REGISTRY, selection_policy=POLICY, require_trigger=not base)
    claimed = 1-role if proof in ("old", "wrong_current") else role
    basis = None
    if proof != "none":
        obs.receive("claim", "assignment",
                    dict(binding=KEY[:5], task_id=KEY[-1], source_id="assignment",
                         kind=ROLES[claimed], asof_ns=11), 12)
        basis = Basis(KEY, "p", "ref", "a" if proof == "old" else "c", "claim",
                      15 if proof == "late" else 13, "w", "2", 1)
    event = None
    if not base:
        history = Prefix("p", "ref", CHANGES if complete else CHANGES[:1], 10, 12, complete)
        launch = replace(NOW, token="c") if mode == "token" else NOW
        dispatches = Dispatches((PRIOR,) if previous else (), 13, mode == "unique_dispatch")
        event = Evidence(launch, history, basis, dispatches)
    result = obs.decide(15, selection=frame, trigger=event)
    if result["automatic_defender_action_authorized"] or result["valid_until_ns"] is not None:
        raise ValueError("use is forbidden")
    return result["phases"]


def compare():
    table = defaultdict(Counter)
    count = 0
    for impl, block, lines, args, z, center, role, action, pause, _ in plan():
        if action != "retain" or pause:
            continue
        count += 1
        frame = Comparison(KEY, "comparison", "frame", 12, 14, lines, args,
                           max(-6, center-1), min(6, center+1))
        for mode, proof, prev, complete in product(MODES, PROOFS, (0, 1), (0, 1)):
            phases = decide(mode, proof, prev, bool(complete), role, frame)
            # Ground truth determined only after predicting.
            winner = max(range(len(lines)), key=lambda i: lines[i][0]*z+lines[i][1])
            truth = "q0" if not role else "q2" if args[winner][1] in ACCESS else "q1"
            category = "excluded" if truth not in phases else (
                "correct" if len(phases) == 1 else "undecided")
            table[f"{mode}/{proof}/{prev}/{complete}/{truth}"][category] += 1
    if count != 384 or len(table) != 240:
        raise ValueError("incomplete grid")
    return table


if __name__ == "__main__":
    result = compare()
    target = HERE / "results380b.json"
    if sys.argv[1:] == ["--capture"]:
        with target.open("x", encoding="utf8", newline="\n") as f:
            json.dump(result, f, sort_keys=True, indent=2)
            f.write("\n")
    if result != json.loads(target.read_text("utf8")):
        raise ValueError("changed results")
    for mode, proof in product(MODES, PROOFS):
        print(mode, proof, *(dict(result[f"{mode}/{proof}/1/1/q{q}"]) for q in range(3)))
