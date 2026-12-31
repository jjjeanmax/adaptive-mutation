"""Post-hoc combination of 379B measurement and 380B assignment logic."""
import json
from collections import Counter, defaultdict
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from score380b import (KEY, NOW, PRIOR, POLICY, REGISTRY, CHANGES, ROLES, ACCESS, plan,
                       Prefix, Basis, Dispatches, Evidence, TaskPhaseObserver)
from workflow_phase_review.task_choice_cells import (Attempt, Arguments, Grid, Sample,
                                                    StagedChoice, partition)


def predict(grid, args, index, proof, role):
    obs = TaskPhaseObserver(KEY, REGISTRY, selection_policy=POLICY, require_trigger=True)
    job = Attempt(NOW.run, KEY[-1], 0, "test")
    prepared = StagedChoice(job, grid, 1, 2, observer=obs)
    causal = None
    if proof != "absent":
        # Faults are injected by an upstream adapter, never inferred.
        claimed = role if proof == "exact" else 1-role
        obs.receive("claim", "assignment",
                    dict(binding=KEY[:5], task_id=KEY[-1], source_id="assignment",
                         kind=ROLES[claimed], asof_ns=11), 12)
        causal = Basis(KEY, "p", "ref", "a" if proof == "stale" else "c", "claim", 13,
                       NOW.workflow, NOW.run, 1)
    event = Evidence(NOW, Prefix("p", "ref", CHANGES, 10, 12, True), causal,
                     Dispatches((PRIOR,), 13, True))
    s = Sample(job, grid, index, 12)
    result = prepared.observe_task(obs, job, grid, args, s, 15, trigger=event, unique=True)
    if result["automatic_defender_action_authorized"] or result["trigger_mode"] != "force_push":
        raise ValueError("unexpected execution or binding")
    return result["phases"]


def run():
    totals = defaultdict(Counter)
    for _, _, lines, args, z, _, role, action, delay, _ in plan():
        if action != "retain" or delay:
            continue
        operands = Arguments(POLICY, args)
        for error in (0, 1):
            grid = Grid(lines, partition(lines, -6, 6, 5, 2, 3, error), error)
            for m in range(max(-6, z-error), min(6, z+error)+1):
                for proof in ("exact", "stale", "absent", "false"):
                    phases = predict(grid, operands, grid.encode(m), proof, role)
                    i = max(range(len(lines)), key=lambda j: lines[j][0]*z+lines[j][1])
                    label = "q0" if not role else "q2" if args[i][1] in ACCESS else "q1"
                    category = "excluded" if label not in phases else (
                        "correct" if len(phases) == 1 else "undecided")
                    totals[f"{error}/{proof}/{label}"][category] += 1
    return totals


if __name__ == "__main__":
    result = run()
    path = HERE / "joint380.json"
    if sys.argv[1:] == ["--capture"]:
        with path.open("x", encoding="utf8", newline="\n") as f:
            json.dump(result, f, sort_keys=True, indent=2)
            f.write("\n")
    if result != json.loads(path.read_bytes()):
        raise ValueError("results disagree")
    for key in sorted(result):
        print(key, dict(result[key]))
