"""Recount the balanced EVE trial from assignments and consumer records alone.

Run python -B verify_blind.py to print the result or add --verify to check it.
Counts concern simulated roles, without a deadline or access to forecasts.
"""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
from itertools import product
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / "experiments/article2-attack-state-lab-v02"
        / "workflow_phase_review/change_trial/eve_blind_measured")
HASHES = {
    "truth": "95da83517aaa1128eb366930b34e79369c25dee51e99a72a9fa5c1d733af1983",
    "journal": "8fc281cdd95d06439459d6c9ad6120dd54ca0605e2314a27cd6b1cdea63953cb",
    "final": "1a4558771d50ef43f36b187e59966d02cf4bc7ef4fcb63127a54332f9bb3c495",
}
BLOCKS = ("direct", "mixed", "equal")
LABEL = {"directory": "q3", "file": "q5"}
PARTS = {"directory": (b"part0", b"part1", b"part2"),
         "file": tuple(bytes(range(i, i + 64)) for i in (0, 64, 128))}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def rows(name):
    raw = (ROOT / f"{name}.jsonl").read_bytes()
    require(sha256(raw).hexdigest() == HASHES[name], f"changed archive: {name}")
    return [json.loads(line) for line in raw.splitlines()]


@dataclass(frozen=True)
class Operation:
    block: str
    resource: str
    version: int
    lane: int
    first_roles: tuple
    target: str
    wrote: bool

    @property
    def rule(self):
        return LABEL[self.resource] if self.wrote else "q0"


def operations():
    plan = rows("truth")
    cases = Counter((s["block"], s["resource"], tuple(s["bits"])) for s in plan)
    require(cases == Counter(product(BLOCKS, LABEL, product((0, 1), repeat=4))),
            "expected one session per block, resource and four-bit assignment")
    require(len({s["session"] for s in plan}) == 96
            and len({t for s in plan for t in s["tasks"]}) == 192, "reused identities")

    def key(row):
        return row["session"], row["task"], row["version"]

    parts = defaultdict(list)
    end = rows("final")
    finals = {key(f): f for f in end}
    require(len(finals) == len(end) == 384 and len({f["operation"] for f in end}) == 384,
            "final operation identities")
    nonces = set()
    last = 0
    for seq, row in enumerate(rows("journal"), 1):
        require(row["seq"] == seq and row["local_ns"] >= last and row["nonce"] not in nonces,
                "journal sequence, time or nonce")
        nonces.add(row["nonce"])
        last = row["local_ns"]
        parts[key(row)].append(row)

    records = []
    for s in plan:
        block, resource, flip = s["block"], s["resource"], s["flip"]
        require((flip in range(4) if block == "mixed" else flip is None)
                and len(s["tasks"]) == 2, "wrong task or flip assignment")
        roles = tuple(LABEL[resource] if bit else "q0" for bit in s["bits"])
        payload = PARTS[resource]
        previous_end = 0
        for i, target in enumerate(roles):
            version, lane = 1 + i // 2, i % 2
            k = s["session"], s["tasks"][lane], version
            history, final = parts.pop(k), finals.pop(k)
            require([r["part"] for r in history] == [1, 2, 3], "fragment coverage")
            if version == 1:
                previous_end = max(previous_end, history[-1]["seq"])
            else:
                require(previous_end < history[0]["seq"], "incomplete first roles")
            for n, (r, fragment) in enumerate(zip(history, payload, strict=True), 1):
                require(r["resource"] == resource == final["resource"]
                        and r["operation"] == final["operation"]
                        and r["sha256"] == sha256(fragment).hexdigest(), "wrong fragment")
                # Check that the deliberately perturbed storage action actually happened.
                save = block == "equal" or bool(s["bits"][i]) != (i == flip)
                require(r["measured_bytes"] == (n * len(fragment) if save else 0),
                        "unexpected stored length")
            require(final["stored_bytes"] == history[-1]["measured_bytes"]
                    and final["sha256"] == sha256(b"".join(payload)).hexdigest(), "wrong final")
            # Only part two supplies the cue. Neither the flip nor final is an input.
            records.append(Operation(block, resource, version, lane, roles[:2], target,
                                     history[1]["measured_bytes"] > 0))
    require(not parts and not finals, "unmatched observations")
    return records


def ceiling(records, features):
    """Best deterministic count on these very labels, including ties."""
    groups = defaultdict(Counter)
    for row in records:
        groups[features(row)][row.target] += 1
    return sum(max(counts.values()) for counts in groups.values())


def evaluate(records):
    def reliability(predicted):
        group = [r for r in records if r.rule == predicted]
        return [sum(r.target == predicted for r in group), len(group)]

    return {
        "n": len(records),
        "truth": dict(Counter(r.target for r in records)),
        "ceiling_resource": ceiling(records, lambda r: r.resource),
        "ceiling_resource_version_write": ceiling(records, lambda r: (r.resource, r.version, r.wrote)),
        "write_rule_correct": sum(r.rule == r.target for r in records),
        "write_rule_false_alarms": sum(r.wrote and r.target == "q0" for r in records),
        "write_rule_misses": sum(not r.wrote and r.target != "q0" for r in records),
        "correct_total_given_prediction": {q: reliability(q) for q in ("q0", "q3", "q5")},
    }


def recount():
    data = operations()
    results = {}
    for block in (*BLOCKS, "pooled"):
        sample = [r for r in data if block == "pooled" or r.block == block]
        second = [r for r in sample if r.version == 2]
        # Give copy controls perfect knowledge of both previous roles.
        controls = {
            "copy_first_own": sum(r.first_roles[r.lane] == r.target for r in second),
            "copy_first_neighbor": sum(r.first_roles[1-r.lane] == r.target for r in second),
            "ceiling_resource_lane_both_first_roles": ceiling(
                second, lambda r: (r.resource, r.lane, r.first_roles)),
        }
        results[block] = {"all": evaluate(sample), "second": {**evaluate(second), **controls}}
    return {
        "sha256": HASHES,
        "sessions": 96,
        "design": "One session per block x resource x four role bits. Two lanes, two versions.",
        "scope": "Simulated q0/q3/q5. No deadline. Pooled features exclude the block.",
        "rule": "After part 2, measured_bytes > 0 predicts q3 for directory or q5 for file, else q0.",
        "reliability": "[correct, total] per predicted class. [0, 0] is undefined.",
        "ceilings": "In-sample sums of modal label counts per feature tuple. No generalization claim.",
        "counts": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    result = recount()
    if parser.parse_args().verify:
        require(json.loads((HERE / "blind.json").read_bytes()) == result, "blind audit mismatch")
        print("OK: 96 sessions, 384 operations, 192 second operations")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
