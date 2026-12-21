"""Audit shortcuts in the serial trial and action sensitivity in a separate archive.

Run python -B verify_shortcuts.py to print the result or add --verify to check it.
No experiment scorer or stored summaries supply the serial labels or counts.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations, permutations
import json
from pathlib import Path
from random import Random

from verify_assignment_policy import TABLE, decisions
from verify_goals import PINS, require

HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / "experiments/article2-attack-state-lab-v02"
        / "workflow_phase_review/change_trial/eve_serial_measured")
PLAN = "9e55dca2b1b6e1478d49c55b29cfae953c1f08a6"
HASHES = {
    "calls": "ffa08d678cdb1ea4ca1858e2718bdca63355da95421311b0977f14eddf3945b4",
    "journal": "d77df9860ac1cb140b40fc323ad463709d6a8e879240718850647388e742b3c5",
    "ticks": "1d33f9979ee889cea2cd594a139308bdb036b34143233c9c3be42d28d98f35b7",
}
PHASES = tuple(f"q{i}" for i in range(6))
CONDITIONS = ("healthy", "lost", "delayed", "neighbor", "edit", "common")
BUDGET_NS = 250_000_000


def rows(name):
    raw = (ROOT / f"{name}.jsonl").read_bytes()
    require(sha256(raw).hexdigest() == HASHES[name], f"changed input: {name}")
    return [json.loads(line) for line in raw.splitlines()]


def operations():
    """Keep host and service clocks separate. Index tasks by the order of enrolment."""
    sessions = {}
    host = local = 0
    for seq, (call, record) in enumerate(zip(rows("calls"), rows("journal"), strict=True), 1):
        require(record == call["reply"] and record["seq"] == seq
                and call["request"].items() <= record.items(), "service response differs")
        require(host <= call["sent_ns"] <= call["arrived_ns"] and local <= record["local_ns"],
                "nonmonotone journal")
        host, local = call["arrived_ns"], record["local_ns"]
        session = sessions.setdefault(record["session"], {})
        session.setdefault(record["task"], []).append(call)
    require(len(sessions) == 180, "session count")
    for sid, tasks in sessions.items():
        require(len(tasks) == 2, "wrong task count")
        for calls in tasks.values():
            require([c["request"]["op"] for c in calls] ==
                    ["begin", "current", "read", "read", "read"] * 2 + ["close"], "bad task order")
            for v, block in enumerate((calls[:5], calls[5:10]), 1):
                begin = block[0]["reply"]
                require(all(c["reply"]["version"] == v and c["reply"]["parts"] == part
                            and c["reply"]["operation"] == begin["operation"]
                            and c["reply"]["resource"] == begin["resource"]
                            for c, part in zip(block, (0, 0, 1, 2, 3), strict=True)), "mixed operation")
        yield sid, list(tasks.items())


def inspect_answer(tick, sid, task, block, target):
    step = tick["step"]
    msg = tick["decisions"]["serial"]
    row = msg["row"]
    require(row["binding"][1] == sid and row["task_id"] == task and row["tick_ns"] == tick["tick_ns"],
            "wrong task or tick")
    require(block[1+step]["arrived_ns"] <= tick["tick_ns"] <= msg["issued_ns"]
            <= msg["received_ns"] < block[2+step]["sent_ns"], "wrong receipt window")
    phases = row["phases"]
    require(phases and set(phases) <= set(PHASES) and len(phases) == len(set(phases)), "invalid phases")
    if len(phases) != 1:
        return "ambiguous", None
    binding = row["operation_binding"]
    require(binding["operation_id"] == block[0]["reply"]["operation"]
            and binding["operation_version"] == tick["version"], "wrong singleton binding")
    if phases != [target]:
        return "wrong", phases[0]
    elapsed = msg["received_ns"] - block[0]["sent_ns"]
    timely = elapsed <= BUDGET_NS and msg["received_ns"] < row["valid_until_ns"]
    return ("timely" if timely else "late"), phases[0]


def answers():
    # Reconstruct the frozen design, never infer labels from the resource or the predictions.
    plan = [(case, a, b) for case in CONDITIONS for a, b in permutations(PHASES, 2)]
    Random(211931).shuffle(plan)
    ticks = {}
    for tick in rows("ticks"):
        key = tick["index"], tick["lane"], tick["version"], tick["step"]
        require(tick["plan"] == PLAN and key not in ticks, "unexpected plan or duplicate tick")
        ticks[key] = tick

    def tally():
        return Counter(timely=0, wrong=0, ambiguous=0, late=0)

    totals, by_phase, by_case = tally(), defaultdict(tally), defaultdict(tally)
    resources, errors = defaultdict(Counter), Counter()
    own = neighbor = first_timely = 0
    for i, ((sid, tasks), (case, a, b)) in enumerate(zip(operations(), plan, strict=True)):
        first = []
        earliest = min(calls[5]["sent_ns"] for _, calls in tasks)
        for lane, (task, calls) in enumerate(tasks):
            tick = ticks.pop((i, lane, 1, 0))
            status, point = inspect_answer(tick, sid, task, calls[:5], (a, b)[lane])
            require(tick["decisions"]["serial"]["received_ns"] < earliest,
                    "future answer used by copy control")
            first_timely += status == "timely"
            first.append(point)
        for lane, (task, calls) in enumerate(tasks):
            target = (b, a)[lane]
            own += first[lane] == target
            neighbor += first[1-lane] == target
            resources[target][calls[5]["request"]["resource"]] += 1
            # Only one answer per second operation goes into the denominator.
            block = calls[5:10]
            inspect_answer(ticks.pop((i, lane, 2, 0)), sid, task, block, target)
            status, point = inspect_answer(ticks.pop((i, lane, 2, 1)), sid, task, block, target)
            for counter in (totals, by_phase[target], by_case[case]):
                counter[status] += 1
            if status == "wrong":
                errors[f"{target}->{point}"] += 1
    require(not ticks and totals.total() == 360 and set(by_phase) == set(PHASES)
            and set(by_case) == set(CONDITIONS)
            and all(c.total() == 60 for c in (*by_case.values(), *by_phase.values())), "denominator")
    return dict(plan=PLAN, inputs=HASHES, sessions=len(plan), second_operations=totals.total(),
                first_timely_correct=first_timely, copy_own_correct=own, copy_neighbor_correct=neighbor,
                resource_counts=resources, file_predicts_q5=dict(
                    true_positive=resources["q5"]["file"], false_negative=resources["q5"]["directory"],
                    true_negative=sum(resources[p]["directory"] for p in PHASES[:-1]),
                    false_positive=sum(resources[p]["file"] for p in PHASES[:-1])),
                serial_second_tick=dict(budget_ns=BUDGET_NS, totals=totals, by_phase=by_phase,
                                        by_condition=by_case, wrong_singletons=errors),
                scope="Scripted targets. Copy controls test the design, not observer use of neighboring labels.")


def sensitivity():
    """decisions() reopens the pinned ZIP and recomputes choices at the P0 cutoffs."""
    menus = list(decisions())
    comparisons = {}
    for left, right in combinations(("q0", "q3", "q5"), 2):
        changes = Counter(f"{menu[left][0]}->{menu[right][0]}" for menu in menus)
        changed = sum(menu[left][0] != menu[right][0] for menu in menus)
        comparisons[f"{left}_vs_{right}"] = dict(
            changed=changed, unchanged=len(menus)-changed, actions=changes,
            different_optimal_sets=sum(menu[left][1] != menu[right][1] for menu in menus))
    return dict(archive=PINS["main_eps0"], snapshots=len(menus), seed=0, fallback="a0",
                template=TABLE.TEMPLATE_VERSION, comparisons=comparisons,
                scope="Separate archive. Fixed observations, varied phase only. No measured policy effect.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    result = dict(serial=answers(), sensitivity=sensitivity())
    if args.verify:
        require(json.loads((HERE / "shortcuts.json").read_bytes()) == result, "shortcut audit changed")
        print("Verified 360 second operations and phase sensitivity on 203 frozen snapshots")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
