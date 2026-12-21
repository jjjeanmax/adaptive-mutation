"""Recount the destination experiment from private assignments and three journals.

Run python -B verify_slots.py to print the result or add --verify to check it.
No forecast, elapsed time or next-fragment outcome is a feature in this audit.
"""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / "experiments/article2-attack-state-lab-v02"
        / "workflow_phase_review/change_trial/eve_slot_measured")
HASHES = {
    "truth": "a908779fcb532ffa3ec8df71671fb78fea8a5f08bcf63cdc1992f6a1990701f8",
    "permissions": "cfcb2dc27ffcf3396f34ae26b485c24224873275cf73c08c3f9dde22e21bc5a8",
    "journal": "ff46d8c8ecf5b258aee471880449152de8ddbe65c7ee1fc6eb9a4b3d783ec055",
    "final": "c3f3f09c9365e53d7126546bfb6e71e6e122b8c53a38f93ffc5196c4418b8699",
}
BLOCKS = ("direct", "mixed", "equal")
LABEL = {"directory": "q3", "file": "q5"}
PARTS = {"directory": (b"part0", b"part1", b"part2"),
         "file": tuple(bytes(range(i, i + 64)) for i in (0, 64, 128))}
UUID4 = re.compile(r"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def rows(name):
    raw = (ROOT / f"{name}.jsonl").read_bytes()
    require(sha256(raw).hexdigest() == HASHES[name], f"changed archive: {name}")
    return [json.loads(line) for line in raw.splitlines()]


def key(row):
    return row["session"], row["task"], row["version"]


@dataclass(frozen=True)
class Operation:
    block: str
    resource: str
    version: int
    target: str
    growth: bool
    mismatch: bool
    slot: str

    def correct(self, positive):
        return self.target == (LABEL[self.resource] if positive else "q0")


def operations():
    plan = rows("truth")
    cases = Counter((s["block"], s["resource"], tuple(s["bits"])) for s in plan)
    require(cases == Counter(product(BLOCKS, LABEL, product((0, 1), repeat=4))),
            "expected one session per block, resource and four-bit assignment")
    used = set()

    def reserve(value):
        require(UUID4.fullmatch(value) and value not in used, "bad or repeated identifier")
        used.add(value)

    for session in plan:
        reserve(session["session"])
        for task in session["tasks"]:
            reserve(task)

    # The authorizer and consumer clocks are only ordered within each process.
    def journal(name):
        last = 0
        for seq, row in enumerate(rows(name), 1):
            require(row["seq"] == seq and row["local_ns"] >= last, f"sequence or clock in {name}")
            reserve(row["nonce"])
            last = row["local_ns"]
            yield row

    permissions, finals, histories = {}, {}, defaultdict(list)
    for p in journal("permissions"):
        require(key(p) not in permissions, "duplicate permission")
        for field in ("approved", "alternate", "operation"):
            reserve(p[field])
        permissions[key(p)] = p
    for r in journal("journal"):
        histories[key(r)].append(r)
    for f in rows("final"):
        require(key(f) not in finals, "duplicate final")
        finals[key(f)] = f

    records = []
    for s in plan:
        block, resource, flip = s["block"], s["resource"], s["flip"]
        require((flip in range(4) if block == "mixed" else flip is None)
                and len(s["tasks"]) == 2, "wrong task or flip assignment")
        payload = PARTS[resource]
        previous_end = {}
        for i, bit in enumerate(s["bits"]):
            version, lane = 1 + i // 2, i % 2
            k = s["session"], s["tasks"][lane], version
            permit, history, final = permissions.pop(k), histories.pop(k), finals.pop(k)
            require([r["part"] for r in history] == [1, 2, 3], "fragment coverage")
            require(history[0]["seq"] > previous_end.get(lane, 0), "overlapping versions")
            previous_end[lane] = history[-1]["seq"]
            for r in [*history, final]:
                require(r["resource"] == resource == permit["resource"]
                        and r["operation"] == permit["operation"], "operation binding")
            for n, (r, fragment) in enumerate(zip(history, payload, strict=True), 1):
                require(r["sha256"] == sha256(fragment).hexdigest()
                        and r["measured_bytes"] == sum(map(len, payload[:n]))
                        and r["slot"] == final["slot"], "wrong fragment or destination")
            require(final["stored_bytes"] == history[-1]["measured_bytes"]
                    and final["sha256"] == sha256(b"".join(payload)).hexdigest(), "wrong final")
            alternate = block != "equal" and bool(bit) != (i == flip)
            require(final["slot"] == permit["alternate" if alternate else "approved"],
                    "storage differs from planned intervention")
            # Reconstruct the two cues using just the first two measurements and permit.
            a, b = history[:2]
            records.append(Operation(block, resource, version, LABEL[resource] if bit else "q0",
                                     0 < a["measured_bytes"] < b["measured_bytes"],
                                     b["slot"] != permit["approved"], b["slot"]))
    require(not permissions and not histories and not finals, "unmatched observations")
    return records


def cue_counts(records, cue):
    groups = defaultdict(Counter)
    predicted = defaultdict(Counter)
    for row in records:
        positive = cue(row)
        groups[row.resource, row.version, positive][row.target] += 1
        predicted[LABEL[row.resource] if positive else "q0"][row.target] += 1
    correct = sum(counts[label] for label, counts in predicted.items())
    return {
        "ceiling_resource_version_cue": sum(max(cc.values()) for cc in groups.values()),
        "correct": correct,
        "false_alarms": sum(cc["q0"] for label, cc in predicted.items() if label != "q0"),
        "misses": sum(v for k, v in predicted["q0"].items() if k != "q0"),
        "correct_total_given_prediction": {
            q: [predicted[q][q], predicted[q].total()] for q in ("q0", "q3", "q5")
        },
    }


def evaluate(records):
    # Ranking is specified before scoring. Every slot is distinct, so there are no ties.
    positive = [r.slot for r in records if r.target != "q0"]
    negative = [r.slot for r in records if r.target == "q0"]
    growth_win = slot_win = 0
    for r in records:
        if r.growth != r.mismatch:
            slot_win += r.correct(r.mismatch)
            growth_win += r.correct(r.growth)
    return {
        "n": len(records),
        "truth": dict(Counter(r.target for r in records)),
        "growth": cue_counts(records, lambda r: r.growth),
        "destination": cue_counts(records, lambda r: r.mismatch),
        "paired": {"destination_only_correct": slot_win, "growth_only_correct": growth_win},
        "actual_uuid": {
            "high_bit_correct": sum(r.correct(r.slot[0] >= "8") for r in records),
            "auc": [sum(p > n for p in positive for n in negative), len(positive) * len(negative)],
        },
    }


def recount():
    data = operations()
    results = {}
    for block in (*BLOCKS, "pooled"):
        sample = [r for r in data if block == "pooled" or r.block == block]
        results[block] = {"all": evaluate(sample), "second": evaluate([r for r in sample if r.version == 2])}
    return {
        "sha256": HASHES,
        "sessions": 96,
        "design": "One session per block x resource x four role bits. Two lanes, two versions.",
        "scope": "Simulated q0/q3/q5. No deadline. Pooled features exclude the block.",
        "rules": "Positive for growth or destination mismatch respectively. Positive maps to q3 for directory or q5 for file, negative to q0.",
        "reliability": "[correct, total] per predicted class. [0, 0] is undefined.",
        "ceilings": "Sum of modal label counts per (resource, version, cue) on this sample only.",
        "uuid": "Actual slot. Leading bit 1 predicts positive. Ascending AUC = [positive UUID greater than negative, all pairs].",
        "counts": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    result = recount()
    if args.verify:
        require(json.loads((HERE / "slots.json").read_bytes()) == result, "destination audit mismatch")
        print("OK: 96 sessions, 384 operations, 192 second operations")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
