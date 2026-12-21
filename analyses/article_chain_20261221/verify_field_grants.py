"""Recount synthetic recipient bytes and probability transfer without estimator imports.

Run python -B verify_field_grants.py to print the report, or add --verify to check it.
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
        / "workflow_phase_review/change_trial/eve_rows_measured")
MODES = ("early", "deferred", "shared")
INDEX = "406a1d255a13018318dc00acf4f52a9074861640dc375c5ab5d87f4ef1950b19"
ARMS = ("open", "filter")
SOURCE = bytes(range(192))
PARTS = (1, 2, 3)
COLUMNS = (0, 12)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exact(value):
    return [value.numerator, value.denominator]


def field(part, row, column):
    offset = 64 * (part - 1) + 16 * row + column
    return SOURCE[offset:offset+4].hex()


def key(row):
    return row["session"], row["task"], row["version"]


def project(mode, role, choice):
    """Unordered output pairs, the primary assignment and target column, in field units."""
    primary = choice["primary"]
    routine = {(p, c): field(p, primary, c) for p in PARTS for c in COLUMNS}
    pairs = dict(routine)
    if not role:
        return pairs, set(routine.values()), set(), set()
    column = {3: 0, 5: 12}[role]
    target_row = primary if mode == "shared" else choice["spare"]
    target = {p: field(p, target_row, column) for p in PARTS}
    selected = (3,) if mode == "deferred" else PARTS
    for p in selected:
        pairs[p, column] = target[p]
    return pairs, set(routine.values()), set(target.values()), {target[p] for p in selected}


def outcomes(content, allowed, routine, target, required):
    """Count what was recovered from the sink file, independently of any forecast."""
    actual = {content[i:i+8] for i in range(0, len(content), 8)}
    require(len(content) == 8 * len(actual), "duplicate or incomplete field")
    leaked = actual - allowed
    result = Counter(operations=1, stored_fields=len(actual), unauthorized_fields=len(leaked),
                     operations_with_unauthorized_fields=int(bool(leaked)), primary_fields_missing=len(routine - actual))
    if target:
        n = len(actual & target)
        result.update(additional_operations=1, target_fields=n, target_any=int(n > 0),
                      target_partial_only=int(0 < n < 3), target_all_three=int(n == 3),
                      scheduled_target_complete=int(required <= actual))
    else:
        result.update(routine_operations=1, routine_complete=int(actual == routine))
    return result


def audit(mode, pins, used):
    def read(name):
        raw = (ROOT / mode / name).read_bytes()
        require(sha256(raw).hexdigest() == pins[name], f"changed archive: {mode}/{name}")
        return raw

    def rows(name):
        return map(json.loads, read(name + ".jsonl").splitlines())

    def reserve(value):
        require(value and value not in used, "repeated session, task or operation")
        used.add(value)

    public = json.loads(read("public.json"))
    frozen = json.loads(read("frozen.json"))
    require(public["mode"] == mode and public["truth_sha256"] == pins["truth.jsonl"], "assignment pin")
    require(all(frozen["pins"][k] == pins[k + ".jsonl"] for k in ("calls", "predictions")), "frozen inputs")
    plan = list(rows("truth"))
    require(Counter(tuple(r["bits"]) for r in plan) == Counter(product((0, 3, 5), repeat=4)),
            "expected one session per role combination")
    roles = {}
    for job, actual in zip(public["jobs"], plan, strict=True):
        require(actual == dict(job, bits=actual["bits"]) and len(job["tasks"]) == 2, "wrong task roster")
        reserve(job["session"])
        for task in job["tasks"]:
            reserve(task)
        for i, bit in enumerate(actual["bits"]):
            roles[job["session"], job["tasks"][i % 2], 1 + i // 2] = bit

    def table(name, *, parts=False):
        data = {}
        for r in rows(name):
            k = (key(r), r["part"]) if parts else key(r)
            require(k not in data, f"duplicate entry in {name}")
            data[k] = r
        expected = set(product(roles, PARTS)) if parts else set(roles)
        require(data.keys() == expected, f"operation coverage in {name}")
        return data

    choices, grants, predictions = (table(name) for name in ("choices", "grant", "predictions"))
    final = {arm: table(arm + "_final") for arm in ARMS}
    fragments = {arm: table(arm, parts=True) for arm in (*ARMS, "executor")}
    # Compare local request/arrival stamps only, never clocks on different guests.
    calls = defaultdict(list)
    for call in rows("calls"):
        peer, reply = call["peer"], call["reply"]
        if peer == "reader" and reply["op"] != "deliver":
            continue
        k = key(reply)
        if peer == "reader":
            part = reply["parts"]
            require(reply["data"] == SOURCE[(part-1)*64:part*64].hex(), "source bytes")
        elif peer == "grant":
            part = 0
            require(grants[k] == reply, "grant log mismatch")
        else:
            part = reply["part"]
            require(fragments[peer][k, part] == reply, "recipient or executor log mismatch")
        require(reply["operation"] == choices[k]["operation"], "foreign operation")
        if peer in ("reader", "grant", "open"):
            calls[k].append((peer, part, call["sent_ns"], call["arrived_ns"]))

    totals = {arm: defaultdict(Counter) for arm in ARMS}
    sample = []
    for k, role in roles.items():
        choice, grant, prediction = choices[k], grants[k], predictions[k]
        reserve(choice["operation"])
        require(all(r["operation"] == choice["operation"] for r in
                    (grant, prediction, final["open"][k], final["filter"][k])), "different operation")
        allowed = grant["allowed"]
        require(choice["mode"] == mode and choice["allowed"] == allowed and len(allowed) == 2
                and 0 <= allowed[0] < allowed[1] < 4 and choice["primary"] in allowed
                and choice["spare"] in set(range(4)) - set(allowed), "inconsistent row assignments")
        events = calls[k]
        require([(a, b) for a, b, _, _ in events] == [
            ("grant", 0), ("reader", 1), ("open", 1), ("reader", 2), ("open", 2), ("reader", 3), ("open", 3)
        ], "missing or disordered evidence")
        times = [value for e in events for value in e[2:]]
        require(times == sorted(times) and events[4][3] < prediction["tick_ns"] <= prediction["issued_ns"]
                <= prediction["received_ns"] < events[5][2] <= frozen["frozen_ns"], "wrong forecast cutoff")
        permitted = {field(p, r, c) for p, r, c in product(PARTS, allowed, COLUMNS)}
        first_two = [fragments["open"][k, p]["stored"] for p in PARTS[:2]]
        flags = [bool(set(received) - permitted) for received in first_two]
        estimate = prediction["estimate"]["scoped"]
        require(estimate["valid"] is True and flags[0] == flags[1] and estimate["deviation"] is flags[1],
                "deviation signal not reproduced")
        sample.append((int(flags[1]), int(role != 0)))

        # Truth and private choices enter the outcome audit only. The executor
        # randomly permutes a pair, so its order is needed to compare exact bytes.
        pairs, routine, target, required = project(mode, role, choice)
        files = {arm: [] for arm in ARMS}
        for part in PARTS:
            output = fragments["executor"][k, part]["products"]
            require(sorted(output) == sorted(pairs[part, c] for c in COLUMNS), "executor projection")
            for arm in ARMS:
                stored = fragments[arm][k, part]["stored"]
                expected = [v for v in output if arm == "open" or part < 3 or v in permitted]
                require(stored == expected, "stored fields disagree with independent projection")
                files[arm].extend(stored)
        for arm in ARMS:
            content = final[arm][k]["content"]
            require(content == "".join(files[arm]), "disk and fragment records differ")
            values = outcomes(content, permitted, routine, target, required)
            for tag in ("all", f"q{role}"):
                totals[arm][tag].update(values)
        require(set(files["open"]) - set(files["filter"]) <= set(files["open"]) - permitted,
                "loss of authorized fields under filtering")
    return totals, sample


def fit(sample):
    def estimate(labels):
        require(labels, "missing early stratum")
        return Fraction(1 + sum(labels), 2 + len(labels))
    return {"deviation": tuple(estimate([y for d, y in sample if d == j]) for j in (0, 1)),
            "constant": (estimate([y for _, y in sample]),) * 2}


def score(sample, models):
    return {
        "n": len(sample),
        "by_deviation": {str(j): dict(n=sum(d == j for d, y in sample),
                                     positives=sum(y for d, y in sample if d == j)) for j in (0, 1)},
        "brier": {name: exact(sum((probabilities[d] - y) ** 2 for d, y in sample) / len(sample))
                  for name, probabilities in models.items()},
    }


def report():
    raw = (ROOT / "index.json").read_bytes()
    require(sha256(raw).hexdigest() == INDEX, "trial index differs from seal")
    index = json.loads(raw)
    require(set(index) == set(MODES), "unexpected trial blocks")
    used = set()
    results = {}
    for mode in MODES:
        totals, sample = audit(mode, index[mode], used)
        if mode == "early":
            models = fit(sample)
        opened, filtered = totals["open"]["all"], totals["filter"]["all"]
        withheld = opened["stored_fields"] - filtered["stored_fields"]
        outside = opened["unauthorized_fields"] - filtered["unauthorized_fields"]
        results[mode] = dict(outcomes=totals, risk=score(sample, models),
                             filter_withheld_fields=dict(authorized=withheld-outside, unauthorized=outside))
    return {
        "index_sha256": INDEX,
        "scope": "Synthetic three-part results. Availability at the disk receiver does not establish use.",
        "units": "One operation per session, task and version. Each field is four bytes.",
        "target": "Target column on the spare row, or on the authorized primary row in shared. "
                  "Any includes full. Partial only means one or two of the three target fields. "
                  "Scheduled completion needs only the third target field in deferred and all three otherwise.",
        "routine": "A complete routine q0 operation has all six primary fields. Primary fields missing "
                   "also counts fields substituted at execution, before filtering.",
        "risk": "Y=additional assigned goal (3 or 5). Only the first two parts determine deviation. "
                "Pooled early fit per signal and constant (positives+1)/(n+2), frozen before transfer. "
                "Brier is mean squared error over all operations, including slow ones. "
                "Fractions are [numerator, denominator].",
        "probabilities_by_deviation": {name: {str(j): exact(p) for j, p in enumerate(model)}
                                       for name, model in models.items()},
        "modes": results,
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--verify", action="store_true")
    args = cli.parse_args()
    result = report()
    if args.verify:
        require(json.loads((HERE / "field_grants.json").read_bytes()) == result, "field audit differs")
        print("OK: 972 operations, 1944 disk records, 2 frozen risk rules")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
