"""Score the fixed passive loss policies only after validating their seals."""
from collections import Counter
import json
from pathlib import Path
import sys

from predict260b import METHODS, MODES, SCENARIOS, predict, prev, src
from score131 import groups, selections, LABELS
from score133d import metrics, matched, gate, outcome
from score187 import transitions, contrast
from score260 import blocks_for, trajectories


def paired(blocks):
    pairs = []
    for group in blocks.values():
        pos = [row for row in group if row[2]]
        neg = [row for row in group if not row[2]]
        # As in 260, each group is paired in archive order, without reuse.
        pairs.extend(zip(pos, neg))
    src.check(all(x[0] != y[0] and x[1] == y[1] for x, y in pairs), "pair mismatch")
    methods = {}
    for k, name in enumerate(METHODS):
        pos, neg = Counter(), Counter()
        both = forced = scores = tags = 0
        for x, y in pairs:
            (p, q, a), (r, s, b) = x[3][k], y[3][k]
            pos[outcome(a, True)] += 1
            neg[outcome(b, False)] += 1
            both += a is True and b is False
            forced += 2*p >= q and 2*r < s
            scores += p*s != r*q
            tags += a != b
        methods[name] = dict(both=both, forced=forced, different_score=scores,
                             different_tag=tags, positive=gate(pos), negative=gate(neg))
    return dict(n=len(pairs), distinct_tasks=len({x[1] for x, _ in pairs}),
                distinct_traces=len({x[0] for pair in pairs for x in pair}),
                methods=methods, change={
                    name: contrast(pairs, k % len(SCENARIOS), k)
                    for k, name in enumerate(METHODS) if not name.startswith("control/")})


def criteria(methods, pairs, mode, view):
    """Keep side-specific tests separate. Full observation is a reference."""
    candidate, base = mode + "/" + view, "control/" + view
    flags = {}
    for unit in ("steps", "pairs"):
        def sides(name):
            if unit == "pairs":
                return pairs["methods"][name]
            return {side: methods[name]["steps"]["selective/all/" + side]
                    for side in ("positive", "negative")}

        old, new = sides(base), sides(candidate)
        fewer = new["positive"]["wrong"] < old["positive"]["wrong"]
        no_more = new["negative"]["wrong"] <= old["negative"]["wrong"]
        passed = new["positive"]["passed"] and new["negative"]["passed"]
        flags[unit] = dict(thresholds=passed, fewer_misses=fewer,
                           no_more_false_alarms=no_more,
                           passed=passed and no_more and (view == "full" or fewer))
    return dict(**flags, passed=all(v["passed"] for v in flags.values()))


def check_controls(old, methods, same, historical):
    for view, prior in zip(SCENARIOS, ("linked", "drop_all", "drop_odd"), strict=True):
        name = "control/" + view
        src.check(methods[name] == old["methods"][prior], "step control changed")
        for key, block in (("same", same), ("all_arguments", historical)):
            src.check(block["methods"][name] == old[key]["methods"][prior],
                      "paired control changed")
            for f in ("n", "distinct_tasks", "distinct_traces"):
                src.check(block[f] == old[key][f], "pair population changed")
        for f in ("brier", "calibration_gap", "bins"):
            src.check(methods[name][f] == methods["abstain/" + view][f],
                      "widening changed the probability")
    src.check(methods["known/full"] == methods["control/full"], "full history changed")


def report(folder):
    seal, predictions = predict(folder)
    src.guard("frozen260b.json", seal)
    control = json.loads((src.HERE/"score260.json").read_bytes())["parts"]
    pool, parts = src.templates(folder), {}
    for split, expected in zip(prev.SPLITS, ((21, 118), (29, 83)), strict=True):
        source = list(src.archive(folder, split))
        traces = []
        for item, answers in zip(source, predictions[split], strict=True):
            key = item["agent"], item["task"]
            steps = item["steps"]
            truth = tuple(s["label"] for s in steps)
            src.check(set(truth) <= LABELS, "unknown reference")
            traces.append((key, tuple(s["tool"] for s in steps), answers, truth))
        same, historical = map(paired, blocks_for(source, traces, pool))
        other = groups(traces, pool, include_plan=False)
        src.check((same["n"], sum(1 for _ in selections(other))) == expected,
                  "matched population")
        methods = {}
        for k, name in enumerate(METHODS):
            methods[name] = dict(**metrics(traces, k), transition=transitions(traces, k),
                                 matched=matched(other, k), trajectories=trajectories(traces, k))
        check_controls(control[split], methods, same, historical)
        tests = {mode + "/" + view: criteria(methods, same, mode, view)
                 for mode in MODES[1:] for view in SCENARIOS}
        parts[split] = dict(same=same, all_arguments=historical, methods=methods,
                            criteria=tests)
    eligible = {mode: all(p["criteria"][mode + "/" + view]["passed"]
                          for p in parts.values() for view in SCENARIOS)
                for mode in MODES[1:]}
    return dict(parts=parts, eligible=eligible, synthetic=True, corporate=None,
                delivery=None, phase_accuracy=None)


if __name__ == "__main__":
    src.check(sys.argv[2:] in ([], ["--write"]), "folder [--write]")
    result = report(Path(sys.argv[1]))
    src.guard("score260b.json", result, len(sys.argv) == 3)
    print("eligible", result["eligible"])
    for split, part in result["parts"].items():
        print(split, part["same"]["n"], {k:v["both"] for k,v in part["same"]["methods"].items()})
