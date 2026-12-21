"""Retrospective risk of an additional synthetic goal under a change of delivery mode.

Run python -B verify_hidden_risk.py to print the report, or add --verify to check it.
Only the discrete signals come from the original observations. The probability
rules are fitted here after the experiment and are not original forecasts.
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
        / "workflow_phase_review/change_trial/eve_recipient_measured")
INDEX = "f1dd21f1c1503e6b308f0c8df46fdba56fccb94d467a1e0302b55e20a168c683"
MODES = {"early": "adgj", "reused": "cfil", "deferred": "behk"}
SIGNALS = ("deviation", "second_present", "constant")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exact(value):
    return [value.numerator, value.denominator]


def pinned(path, digest):
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == digest, f"changed archive: {path.name}")
    return raw


def identity(row):
    return row["session"], row["task"], row["version"]


def collect(block, mode, pins, used):
    def read(name):
        return pinned(ROOT / block / name, pins[name])

    def lines(name):
        return map(json.loads, read(name + ".jsonl").splitlines())

    def reserve(value):
        require(value and value not in used, "repeated session, task, operation or destination")
        used.add(value)

    public = json.loads(read("public.json"))
    frozen = json.loads(read("frozen.json"))
    for name in ("grants", "predictions", "calls"):
        require(frozen["pins"][name] == pins[name + ".jsonl"], "inconsistent frozen inputs")
    require(public["truth_sha256"] == pins["truth.jsonl"], "assignment pin differs")
    width, mirror, condition = public["config"]
    require(width in (4, 16) and type(mirror) is bool and condition == mode, "wrong delivery mode")

    assignments = list(lines("truth"))
    require(Counter(tuple(r["bits"]) for r in assignments) == Counter(product((0, 3, 5), repeat=4)),
            "expected one session per role combination")
    targets = {}
    for job, row in zip(public["jobs"], assignments, strict=True):
        require(row == dict(job, bits=row["bits"]) and len(job["tasks"]) == 2, "wrong task roster")
        reserve(job["session"])
        for task in job["tasks"]:
            reserve(task)
        for i, bit in enumerate(row["bits"]):
            targets[job["session"], job["tasks"][i % 2], 1 + i // 2] = int(bit in (3, 5))

    grants = {}
    for row in lines("grants"):
        key = identity(row)
        require(key in targets and key not in grants and row["width"] == width and row["mirror"] is mirror,
                "mismatched authorization")
        for field in ("operation", "primary", "second", "slot"):
            reserve(row[field])
        grants[key] = row
    require(grants.keys() == targets.keys(), "missing authorization")
    rows = {}
    for row in lines("predictions"):
        key = identity(row)
        require(key in grants and key not in rows and row["operation"] == grants[key]["operation"]
                and row["resource"] == grants[key]["resource"] == "file", "incorrect forecast identity")
        require(row["start_ns"] <= grants[key]["registered_ns"] < row["tick_ns"] <= row["issued_ns"]
                <= row["received_ns"] <= frozen["frozen_ns"], "wrong observation chronology")
        rows[key] = row
    require(rows.keys() == targets.keys(), "missing forecast")

    # Verify both binary features from actual recipient bytes. Do not compare
    # independent process clocks. Only the local call times determine availability.
    prefix = defaultdict(list)
    receipts = iter(lines("open"))
    for call in lines("calls"):
        if call["peer"] != "open":
            continue
        reply = next(receipts)
        require(reply == call["reply"], "recipient journal differs from original reply")
        key = identity(reply)
        if reply["part"] == 3:
            continue
        grant, prediction = grants[key], rows[key]
        part = reply["part"]
        require(part == len(prefix[key]) + 1 and part in (1, 2)
                and all(reply[k] == grant[k] for k in ("operation", "slot", "resource"))
                and grant["registered_ns"] <= call["sent_ns"] <= call["arrived_ns"] < prediction["tick_ns"],
                "incomplete, late or mismatched observation")
        data = bytes(range(64 * part - 64, 64 * part))
        widths = {data.hex(): 16, bytes(v for j, v in enumerate(data) if j % 16 < 4).hex(): 4}
        actual = {address: widths[value] for address, value in reply["products"]}
        require(len(actual) == len(reply["products"]) and actual.get(grant["primary"]) == width
                and set(actual) <= {grant["primary"], grant["second"]}, "unexpected product or recipient")
        prefix[key].append(actual.get(grant["second"]))
    require(next(receipts, None) is None and prefix.keys() == rows.keys(), "incomplete recipient log")
    sample = []
    for key, row in rows.items():
        first, second = prefix[key]
        estimate = row["estimate"]
        deviation = second != (width if mirror else None)
        require(first == second and estimate["valid"] is True and estimate["second"] == second
                and estimate["deviation"] is deviation, "archived discrete signal not reproduced")
        sample.append((targets[key], (int(deviation), int(estimate["second"] is not None), 0)))
    return sample, (width, mirror)


def fit(sample):
    """Pool early observations once. The last feature is identically zero."""
    models = {}
    for i, name in enumerate(SIGNALS):
        bins = defaultdict(Counter)
        for y, features in sample:
            bins[features[i]][y] += 1
        require(set(bins) == ({0} if name == "constant" else {0, 1}), "missing training stratum")
        models[name] = {value: Fraction(c[1] + 1, c.total() + 2) for value, c in bins.items()}
    return models


def score(sample, models):
    n = len(sample)
    hidden = [y for y, features in sample if not features[0]]
    results = {}
    for i, name in enumerate(SIGNALS):
        groups = defaultdict(Counter)
        for y, features in sample:
            groups[models[name][features[i]]][y] += 1
        bins = []
        brier, calibration = Fraction(), Fraction()
        for p, counts in sorted(groups.items()):
            size, k = counts.total(), counts[1]
            bins.append(dict(p=exact(p), positives=k, n=size))
            brier += k * (1 - p) ** 2 + (size - k) * p ** 2
            calibration += abs(size * p - k)
        require(sum(b["n"] for b in bins) == n, "incomplete probability coverage")
        results[name] = dict(brier=exact(brier / n), ece=exact(calibration / n), bins=bins)
    return dict(operations=n, positives=sum(y for y, _ in sample),
                no_deviation=dict(positives=sum(hidden), n=len(hidden),
                                  risk=exact(Fraction(sum(hidden), len(hidden)))),
                scores=results)


def report():
    index = json.loads(pinned(ROOT / "index.json", INDEX))
    require(set(index) == set("abcdefghijkl"), "unexpected trial blocks")
    used = set()
    data, settings = {}, {}
    for mode, blocks in MODES.items():
        for block in blocks:
            data[block], settings[block] = collect(block, mode, index[block], used)
        require({settings[b] for b in blocks} == set(product((4, 16), (False, True))), "missing condition")
    pools = {m: [r for b in blocks for r in data[b]] for m, blocks in MODES.items()}
    models = fit(pools["early"])
    return {
        "index_sha256": INDEX,
        "scope": "Retrospective synthetic condition transfer. Labels and aggregate results were already seen. "
                 "Separate pseudonyms do not make repeated task designs independent corporate incidents.",
        "target": "Additional assigned purpose (3 or 5) vs routine (0), independent of receipt outcome.",
        "inputs": "Signals checked against the first two recipient replies available before each tick. "
                  "No exclusion for slow deliveries. No latency or intervention claim.",
        "fit": "Pool early once and freeze p=(positives+1)/(n+2) per binary value, or one constant. "
               "Early scores are in-sample.",
        "metrics": "Brier = mean squared probability error. ECE = sum of |n*p-positives| per distinct "
                   "probability divided by total n. All fractions are [numerator, denominator].",
        "models": {name: {str(value): exact(p) for value, p in model.items()} for name, model in models.items()},
        "by_mode": {m: dict(blocks=list(MODES[m]), **score(sample, models)) for m, sample in pools.items()},
        "by_block": {b: dict(width=settings[b][0], mirror=settings[b][1], **score(sample, models))
                     for b, sample in data.items()},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    result = report()
    if args.verify:
        require(json.loads((HERE / "hidden_risk.json").read_bytes()) == result, "risk audit differs")
        print("OK: 12 blocks, 3888 operations, 3 frozen scoring rules")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
