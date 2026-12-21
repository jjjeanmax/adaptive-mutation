"""Recount synthetic product use from four primary journals in each EVE block.

Run python -B verify_product.py to print the result or add --verify to check it.
No forecast, issue time or decision file is consulted.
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
        / "workflow_phase_review/change_trial/eve_product_measured")
WIDTHS = {"a": 0, "b": 4, "c": 16}
PHASES = ("q0", "q3", "q5")
EXTRA = {4: "q3", 16: "q5"}
UUID4 = re.compile(r"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}")
PARTS = tuple(bytes(range(i, i + 64)) for i in (0, 64, 128))
IDENTITY = {"session", "task", "version", "operation", "resource", "slot"}
STAMP = {"nonce", "local_ns", "seq"}
SCHEMA = {
    "truth": {"session", "tasks", "resource", "bits"},
    "permissions": IDENTITY | STAMP | {"width"},
    "journal": IDENTITY | STAMP | {"part", "measured_bytes", "sha256", "products"},
    "final": IDENTITY | {"stored_bytes", "sha256", "products"},
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def rows(block, name, pins):
    raw = (ROOT / block / f"{name}.jsonl").read_bytes()
    pins[block][name] = sha256(raw).hexdigest()
    for line in raw.splitlines():
        row = json.loads(line, object_pairs_hook=unique)
        require(set(row) == SCHEMA[name] and row["resource"] == "file", f"{block}/{name} schema")
        for field in ("version", "seq", "local_ns", "part", "measured_bytes", "stored_bytes", "width"):
            if field in row:
                require(type(row[field]) is int and row[field] >= 0, f"invalid {field}")
        yield row


def expected(data):
    """Reconstruct the bytes, independently of label, block and implementation."""
    return {0: "04" * (len(data) // 64),
            4: bytes(v for j, v in enumerate(data) if j % 16 < 4).hex(),
            16: data.hex()}


def decode(row, data):
    signatures = {raw: width for width, raw in expected(data).items()}
    values = row["products"]
    require(isinstance(values, list) and values == sorted(set(values)) and values
            and all(value in signatures for value in values), "unrecognized or repeated product")
    return tuple(sorted(signatures[value] for value in values))


def infer(width, observed):
    """Use only the permit and measured products from the second fragment."""
    if width is None:
        possible = {q for w in observed if 0 not in set(observed) - {w} for q in infer(w, observed)}
        return tuple(sorted(possible))
    require(width in observed, "missing authorized output")
    extra = set(observed) - {width}
    if extra:
        require(len(extra) == 1 and extra <= EXTRA.keys(), "unexpected additional output")
        return (EXTRA[extra.pop()],)
    return ("q0", EXTRA[width]) if width in EXTRA else ("q0",)


@dataclass(frozen=True)
class Observation:
    block: str
    version: int
    lane: int
    truth: str
    width: int
    outputs: tuple
    previous: tuple
    sibling_first: tuple
    first_labels: tuple


def block_records(block, used, pins):
    def reserve(value):
        require(isinstance(value, str) and UUID4.fullmatch(value) and value not in used,
                "invalid or repeated pseudonym, operation, slot or nonce")
        used.add(value)

    def journal(name):
        last = 0
        for seq, row in enumerate(rows(block, name, pins), 1):
            require(row["seq"] == seq and row["local_ns"] >= last, f"sequence or clock in {name}")
            last = row["local_ns"]
            reserve(row["nonce"])
            yield row

    def key(row):
        return row["session"], row["task"], row["version"]

    sessions = list(rows(block, "truth", pins))
    for s in sessions:
        require(isinstance(s["tasks"], list) and len(s["tasks"]) == 2 and isinstance(s["bits"], list)
                and all(type(bit) is int for bit in s["bits"]), "invalid assignment")
        reserve(s["session"])
        for task in s["tasks"]:
            reserve(task)
    require(Counter(tuple(s["bits"]) for s in sessions) == Counter(product((0, 3, 5), repeat=4)),
            "expected one session per four-role assignment")

    permits, histories, finals = {}, defaultdict(list), {}
    for row in journal("permissions"):
        require(row["width"] == WIDTHS[block] and key(row) not in permits, "mismatched or repeated permit")
        reserve(row["slot"])
        reserve(row["operation"])
        permits[key(row)] = row
    for row in journal("journal"):
        histories[key(row)].append(row)
    for row in rows(block, "final", pins):
        require(key(row) not in finals, "duplicate final")
        finals[key(row)] = row

    records = []
    for s in sessions:
        labels = tuple(f"q{bit}" for bit in s["bits"])
        first_products = ()
        first_end = 0
        for v in (1, 2):
            keys = [(s["session"], task, v) for task in s["tasks"]]
            require(all(k in permits and k in histories and k in finals for k in keys),
                    "missing operation, permit or final record")
            pair = [histories.pop(k) for k in keys]
            require(all([r["part"] for r in h] == [1, 2, 3] for h in pair), "fragment coverage")
            require(max(h[0]["seq"] for h in pair) < min(h[1]["seq"] for h in pair),
                    "neighboring first output not yet observed")
            if v == 2:
                require(first_end < min(h[0]["seq"] for h in pair), "versions overlap")
            measured = []
            for lane, (k, history) in enumerate(zip(keys, pair, strict=True)):
                permit, final = permits.pop(k), finals.pop(k)
                require(all(all(row[name] == permit[name] for name in IDENTITY) for row in [*history, final]),
                        "wrong operation, resource or destination")
                width, role = permit["width"], labels[2 * (v - 1) + lane]
                prescribed = {width} | {w for w, phase in EXTRA.items() if phase == role}
                for n, (r, data) in enumerate(zip(history, PARTS, strict=True), 1):
                    require(r["sha256"] == sha256(data).hexdigest() and r["measured_bytes"] == n * 64
                            and set(decode(r, data)) == prescribed, "fragment or product differs from design")
                raw = b"".join(PARTS)
                require(final["stored_bytes"] == len(raw) and final["sha256"] == sha256(raw).hexdigest()
                        and set(decode(final, raw)) == prescribed, "final object or accumulated output mismatch")
                current = decode(history[1], PARTS[1])
                # The sibling's second response can still be in the future.
                # Its first response is earlier in every admitted pair.
                sibling = decode(pair[1 - lane][0], PARTS[0])
                measured.append(current)
                records.append(Observation(block, v, lane, role, width, current, first_products, sibling, labels[:2]))
            if v == 1:
                first_products = tuple(measured)
                first_end = max(h[-1]["seq"] for h in pair)
    require(not permits and not histories and not finals, "extra operation or journal entry")
    return records


def classes(records, feature):
    groups = defaultdict(Counter)
    for row in records:
        groups[row.version, row.lane, feature(row)][row.truth] += 1
    return list(groups.values())


def ceiling(records, feature):
    return sum(max(counts.values()) for counts in classes(records, feature))


def full_prefix(row):
    return row.outputs, row.width, row.previous, row.sibling_first


def constrained(records):
    """Exact bound per fixed block with a 1/20 exclusion budget per role.

    On pure inputs the true singleton dominates. Every impure input here is a
    two-way tie. Returning both labels, or either singleton, dominates all
    other sets in current correct singleton and exclusion counts. For a tie
    of size k+k, each singleton spends k exclusions to gain k correct.
    """
    groups = classes(records, full_prefix)
    sizes = Counter(r.truth for r in records)
    caps = tuple(sizes[p] // 20 for p in PHASES)
    targets = tuple((4 * sizes[p] + 4) // 5 for p in PHASES)
    pure = Counter()
    states = {(0, 0, 0)}
    ties = Counter()
    collision = set()
    for cell in groups:
        if len(cell) == 1:
            pure.update(cell)
            continue
        require(len(cell) == 2 and len(set(cell.values())) == 1, "unexpected ambiguity class")
        collision.update(cell)
        ties[max(cell.values())] += 1
        old = tuple(states)
        for excluded, count in cell.items():
            pos = PHASES.index(excluded)
            for spent in old:
                updated = spent[pos] + count
                if updated <= caps[pos]:
                    states.add((*spent[:pos], updated, *spent[pos+1:]))
    require(len(collision) in (0, 2), "unexpected mix of collision types")
    maxima = pure.copy()
    for role in collision:
        opposite, = collision - {role}
        maxima[role] += max(state[PHASES.index(opposite)] for state in states)
    return {
        "labels": list(PHASES),
        "targets": list(targets),
        "exclusion_caps": list(caps),
        "pure_inputs_correct": [pure[p] for p in PHASES],
        "max_correct_by_role_under_caps": [maxima[p] for p in PHASES],
        "tie_cells_by_count_per_label": {str(k): v for k, v in ties.items()},
        "max_correct_under_caps": sum(pure.values()) + max(map(sum, states)),
    }


def classify(records, variant):
    confusion = {phase: Counter() for phase in PHASES}
    for r in records:
        answer = infer(None if variant == "unregistered" else r.width, r.outputs)
        if variant == "forced_ordinary" and len(answer) > 1:
            answer = ("q0",)
        if variant == "allow_hidden_extra" and r.outputs == (r.width,):
            answer = PHASES
        confusion[r.truth]["|".join(answer)] += 1
    correct = sum(counts[phase] for phase, counts in confusion.items())
    excluded = sum(count for phase, counts in confusion.items()
                   for answer, count in counts.items() if phase not in answer.split("|"))
    return {
        "by_truth_then_answer": {phase: dict(c) for phase, c in confusion.items()},
        "correct_singletons": correct,
        "ambiguous": sum(count for c in confusion.values() for answer, count in c.items() if "|" in answer),
        "truth_excluded": excluded,
    }


def evaluate(records):
    n = len(records)
    return {
        "operations": n,
        "truth": dict(Counter(r.truth for r in records)),
        "answers": {name: classify(records, name) for name in
                    ("unregistered", "registered", "forced_ordinary", "allow_hidden_extra")},
        "ceilings": {
            "no_product": ceiling(records, lambda r: ()),
            "permit_only": ceiling(records, lambda r: r.width),
            "part2_only": ceiling(records, lambda r: r.outputs),
            "part2_neighbor": ceiling(records, lambda r: (r.outputs, r.sibling_first)),
            "part2_own_previous": ceiling(records, lambda r: (r.outputs, r.previous[r.lane] if r.previous else ())),
            "part2_previous_pair": ceiling(records, lambda r: (r.outputs, r.previous)),
            "part2_previous_pair_neighbor": ceiling(records, lambda r: (r.outputs, r.previous, r.sibling_first)),
            "part2_permit": ceiling(records, lambda r: (r.width, r.outputs)),
            "part2_permit_previous_pair_neighbor": ceiling(records, full_prefix),
        },
        "minimum_correct_for_four_fifths": (4 * n + 4) // 5,
    }


def recount():
    used = set()
    pins = {block: {} for block in WIDTHS}
    records = [r for block in WIDTHS for r in block_records(block, used, pins)]
    balance = Counter((r.width, r.version, r.lane, r.truth) for r in records)
    require(balance == Counter({cell: 27 for cell in product(WIDTHS.values(), (1, 2), (0, 1), PHASES)}),
            "unbalanced product trial")
    second = [r for r in records if r.version == 2]
    blocks = {block: [r for r in records if r.block == block] for block in WIDTHS}
    bounds = {block: constrained(sample) for block, sample in blocks.items()}
    return {
        "sha256": pins,
        "design": "One file, two concurrent tasks, two versions. The same 81 assignment combinations recur "
                  "at each width in separately pseudonymized sessions. Blocks are dependent.",
        "scope": "Synthetic q0/q3/q5. Offline audit without timeliness or incident claims.",
        "observations": "Neighbor part 1 precedes each current part 2 in journal order. "
                        "No receipt at the estimator is inferred from this ordering.",
        "width_by_block": WIDTHS,
        "sessions": len(records) // 4,
        "operations_per_width_version_lane_role": 27,
        "input": "Part 2 outputs and the authorized width. History uses both completed version 1 outputs "
                 "when available. Neighbor means the other concurrent task's part 1 on this consumer.",
        "answers": "Unregistered omits width. Registered allows the two roles when the extra product "
                   "duplicates a required output. Forced ordinary resolves ties to q0. Allow hidden extra "
                   "allows omission of an additional output in both parts.",
        "ceilings": "Counts of sample modes summed over feature tuples with version and lane. Unknown width "
                    "is meaningful only when pooled. Block, identifiers, times and final records are excluded.",
        "counts": {**{block: evaluate(sample) for block, sample in blocks.items()},
                   "pooled": evaluate(records), "second_version": evaluate(second)},
        "risk_constrained": {
            "scope": "Full listed input with known width. Deterministic sets. Zero delay assumed. "
                     "Min 4/5 correct singletons and max 1/20 exclusions per role and block.",
            "blocks": bounds,
            "required_correct": sum(sum(b["targets"]) for b in bounds.values()),
            "max_correct_under_caps": sum(b["max_correct_under_caps"] for b in bounds.values()),
        },
        "oracle_controls_second_version": {
            "copy_first_own": sum(r.first_labels[r.lane] == r.truth for r in second),
            "copy_first_neighbor": sum(r.first_labels[1 - r.lane] == r.truth for r in second),
            "ceiling_both_first_labels": ceiling(second, lambda r: r.first_labels),
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    result = recount()
    if args.verify:
        expected_report = json.loads((HERE / "product.json").read_bytes(), object_pairs_hook=unique)
        require(result == expected_report, "product input digests or results changed")
        print("OK: 243 synthetic sessions, 972 operations, 2916 fragments")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
