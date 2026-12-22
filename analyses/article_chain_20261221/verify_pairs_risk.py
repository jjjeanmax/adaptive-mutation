"""Independent field-pair audit. No observer, executor or policy imports.

Run python -B verify_pairs_risk.py for JSON or add --verify to check pairs_risk.json.
"""
import argparse
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256
from itertools import product
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / "experiments/article2-attack-state-lab-v02"
        / "workflow_phase_review/change_trial/eve_pairs_measured")
INDEX = "2cf1ffd7e3b7a76b223b76fd4a427ea6072c1ac17fcc0ca99782ddc0c96a7a3f"
PLAN = "220f7dc860e557a7c68ebb53c7d1ce5d8e6aa12b"
MODES = ("early", "deferred", "shared", "benign_fault")
PARTS = (1, 2, 3)
ROLES = (0, 3, 5)
DELTAS = ("none", "id", "value")
SOURCE = bytes(range(192))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exact(value):
    return [value.numerator, value.denominator]


def identity(row):
    return row["session"], row["task"], row["version"]


def delta(grant, part, products):
    """Match both unordered fragments to their column and index within this part."""
    pairs, active = grant["pairs"], grant["active"]
    require(type(active) is int and active in (0, 1) and len(pairs) == 2 and
            all(type(p) is list and len(p) == 2 for p in pairs), "malformed choice")
    rows = pairs[0] + pairs[1]
    require(all(type(r) is int for r in rows) and sorted(rows) == [0, 1, 2, 3], "bad permutation")
    require(type(products) is list and len(products) == 2 and len(set(products)) == 2,
            "two distinct fields required")
    start = (part-1)*64
    flags = []
    for column, offset in enumerate((0, 12)):
        positions = [start + pair[column]*16 + offset for pair in pairs]
        matches = [i for i, pos in enumerate(positions) if SOURCE[pos:pos+4].hex() in products]
        require(len(matches) == 1, "wrong column, part or row")
        flags.append(matches[0] != active)
    require(not all(flags), "both columns changed")
    return DELTAS[flags[0] + 2*flags[1]]


def audit(mode, pins, used):
    def read(name):
        data = (ROOT / mode / name).read_bytes()
        require(sha256(data).hexdigest() == pins[name], f"changed {mode}/{name}")
        return data

    def rows(name):
        return map(json.loads, read(name + ".jsonl").splitlines())

    def fresh(value):
        require(value and value not in used, "duplicate task, session or operation")
        used.add(value)

    public = json.loads(read("public.json"))
    frozen = json.loads(read("frozen.json"))
    require(public["plan"] == PLAN and public["mode"] == mode and
            public["truth_sha256"] == pins["truth.jsonl"], "assignment pin")
    require(all(frozen["pins"][k] == pins[k + ".jsonl"] for k in ("calls", "predictions")), "freeze")
    roster = set()
    for job in public["jobs"]:
        require(set(job) == {"session", "tasks", "resource"} and job["resource"] == "file"
                and len(job["tasks"]) == 2, "wrong roster")
        fresh(job["session"])
        for task in job["tasks"]:
            fresh(task)
            roster.update((job["session"], task, version) for version in (1, 2))
    require(len(roster) == 324, "incomplete roster")

    def table(name, parts=False):
        result = {}
        for row in rows(name):
            key = identity(row)
            j = (key, row["part"]) if parts else key
            require(j not in result, "duplicate key in " + name)
            result[j] = row
        require(set(result) == (set(product(roster, PARTS)) if parts else roster),
                "incomplete coverage in " + name)
        return result

    grants, outputs = table("grant"), table("executor", True)
    histories = {}
    for key in roster:
        grant = grants[key]
        fresh(grant["operation"])
        history = []
        for part in PARTS:
            out = outputs[key, part]
            require(out["operation"] == grant["operation"], "unbound products")
            history.append(delta(grant, part, out["products"]))
        histories[key] = tuple(history)

    # Reconstruct the observer input before consulting predictions or labels.
    predictions = table("predictions", True)
    for (key, part), p in predictions.items():
        require(p["operation"] == grants[key]["operation"] and
                p["estimate"]["scoped"]["delta"] == histories[key][part-1], "prediction delta mismatch")
    windows = defaultdict(list)
    for call in rows("calls"):
        peer, reply = call["peer"], call["reply"]
        if peer == "reader" and reply["op"] != "deliver":
            continue
        key = identity(reply)
        grant = grants[key]
        require(reply["operation"] == grant["operation"], "crossed task")
        if peer == "grant":
            part = 0
            require(reply == grant, "grant call mismatch")
        elif peer == "reader":
            part = reply["parts"]
            require(reply["data"] == SOURCE[(part-1)*64:part*64].hex(), "source bytes")
        else:
            part = reply["part"]
            if peer == "executor":
                request = call["request"]
                require(reply == outputs[key, part] and request["pairs"] == grant["pairs"]
                        and request["active"] == grant["active"] and request["mode"] == mode
                        and request["data"] == SOURCE[(part-1)*64:part*64].hex(), "executor mismatch")
        windows[key].append((peer, part, call["sent_ns"], call["arrived_ns"]))

    for key, events in windows.items():
        stamps = [s for event in events for s in event[2:]]
        require(stamps == sorted(stamps) and stamps[-1] <= frozen["frozen_ns"]
                and len(events) == 16 and events[0][:2] == ("grant", 0), "call order")
        for part in PARTS:
            block = events[1+5*(part-1):1+5*part]
            require([e[0] for e in block[:2]] == ["reader", "executor"] and
                    {e[0] for e in block[2:]} == {"open", "whole", "select"}
                    and all(e[1] == part for e in block), "unexpected delivery sequence")
            p = predictions[key, part]
            require(block[1][3] < p["tick_ns"] <= p["issued_ns"] <= p["received_ns"] <= block[2][2],
                    "decision outside prefix")
    require(windows.keys() == roster, "incomplete chronology")

    # The following private data validate the experiment only. Never feed them to delta().
    truth = list(rows("truth"))
    require(Counter(tuple(job["bits"]) for job in truth) == Counter(product(ROLES, repeat=4)),
            "incomplete design")
    choices = table("choices")
    sample = []
    for job, actual in zip(public["jobs"], truth, strict=True):
        require(actual == dict(job, bits=actual["bits"]), "truth not bound to roster")
        for pos, role in enumerate(actual["bits"]):
            key = job["session"], job["tasks"][pos % 2], 1 + pos//2
            g, c = grants[key], choices[key]
            require(c["operation"] == g["operation"] and c["pairs"] == g["pairs"]
                    and c["active"] == g["active"] and c["mode"] == mode, "choice mismatch")
            slip = c["slip"]
            allowed = (3, 5) if mode == "benign_fault" and role == 0 else (0,)
            require(type(slip) is int and slip in allowed, "invalid clerical switch")
            change = {0:"none", 3:"id", 5:"value"}[role or slip]
            expected = tuple(change if mode in ("early", "benign_fault")
                             or (mode == "deferred" and part == 3) else "none" for part in PARTS)
            require(histories[key] == expected, "implementation differs from sealed role")
            sample.append((histories[key], role))
    return sample


def groups(sample, part):
    cells = {key: Counter() for key in DELTAS}
    for path, role in sample:
        cells[path[part-1]][role] += 1
    return cells


def fit(sample, part):
    cells = groups(sample, part)
    require(all(sum(c.values()) == 108 for c in cells.values()), "unbalanced early strata")

    def probability(c):
        return Fraction(c[3] + c[5] + 1, sum(c.values()) + 2)

    return {"by_delta": {d: probability(c) for d,c in cells.items()},
            "constant": {d: probability(sum(cells.values(), Counter())) for d in DELTAS}}


def counts(cell):
    n = sum(cell.values())
    positive = cell[3] + cell[5]
    return dict(n=n, by_role={"q"+str(y):cell[y] for y in ROLES},
                observed_additional=exact(Fraction(positive, n)) if n else None,
                upper_correct=max(cell.values(), default=0),
                q0_overlap_pairs=min(cell[0], positive))


def score(sample, part, rules):
    strata = groups(sample, part)
    paths = defaultdict(Counter)
    for path, role in sample:
        paths[",".join(path[:part])][role] += 1
    squared = {name: exact(sum((rule[path[part-1]] - int(role != 0))**2 for path, role in sample)
                           / len(sample)) for name, rule in rules.items()}
    breakdown = {}
    for d, cell in strata.items():
        # A second computation uses only the frequency of each outcome in this stratum.
        n = sum(cell.values())
        error = {name: exact((cell[0]*rule[d]**2 + (n-cell[0])*(1-rule[d])**2)/n) if n else None
                 for name,rule in rules.items()}
        breakdown[d] = dict(counts(cell), brier=error)
    for name in rules:
        weighted = sum(r["n"] * Fraction(*r["brier"][name]) for r in breakdown.values() if r["n"])
        require(exact(weighted/len(sample)) == squared[name], "pooled Brier disagrees with strata")
    return dict(n=len(sample), brier=squared, by_delta=breakdown,
                by_history={h:counts(c) for h,c in paths.items()},
                upper_correct_by_history=sum(max(c.values()) for c in paths.values()),
                q0_overlap_pairs_by_history=sum(min(c[0], c[3]+c[5]) for c in paths.values()),
                q0_excluded_by_forced_switch=strata["id"][0] + strata["value"][0])


def pinned_index():
    raw = (ROOT / "index.json").read_bytes()
    require(sha256(raw).hexdigest() == INDEX, "trial index differs from seal")
    index = json.loads(raw)
    require(set(index) == set(MODES), "unexpected trial blocks")
    return index


def report():
    index = pinned_index()
    used = set()
    samples = {mode: audit(mode, index[mode], used) for mode in MODES}
    models = {part: fit(samples["early"], part) for part in PARTS}
    samples["early_plus_benign_fault"] = samples["early"] + samples["benign_fault"]
    return {
        "index_sha256": INDEX, "plan": PLAN, "primary_part": 3,
        "scope": "Synthetic tasks only. Y=additional assignment q3 or q5. Each part scores all operations "
                 "including late ones. Brier is mean squared error. Fractions are [numerator, denominator].",
        "fit": "At each part only early counts enter (positives+1)/(n+2), by current delta or pooled. "
               "Early is in-sample, other single modes are transfer, pooled early+benign_fault is descriptive.",
        "ceiling": "Sum of modal q0/q3/q5 counts by own delta prefix. No timestamps, labels, modes, "
                   "neighbor, order, absolute indices or IDs as features. Overlap pairs are the maximum "
                   "number of disjoint q0 vs additional-goal pairs with the same observation. Forced switch "
                   "excludes q0 on id or value change.",
        "probabilities": {str(p):{name:{d:exact(prob) for d,prob in rule.items()}
                                  for name,rule in model.items()} for p,model in models.items()},
        "modes": {mode:{str(p):score(sample, p, models[p]) for p in PARTS} for mode,sample in samples.items()},
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--verify", action="store_true")
    args = cli.parse_args()
    result = report()
    if args.verify:
        require(json.loads((HERE / "pairs_risk.json").read_bytes()) == result, "risk audit differs")
        print("OK: 1,296 operations, 3,888 field comparisons, sealed roles and exact risk transfer")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
