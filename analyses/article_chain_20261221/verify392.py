"""Reconstruct the 392 outcomes without the dispatcher, worker or scoring functions.

The recipe order is shared with the collection. The per-run clocks are gone,
so only bounds and accounting identities can be checked for timing results.
"""
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256
from itertools import product
import json
import math
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture392 import recipes


PHASE = {"list": 1, "reserve": 2, "lookup": 3, "forward": 4, "store": 5}
PAYLOAD = {"list": "1", "reserve": "7", "lookup": "sample", "forward": "sample", "store": "sample"}
BASELINES = ("local", "separate")
TARGETS = ("pair", "known", "blind")
PHASES = tuple("q" + str(q) for q in range(6))


def require(condition, label):
    if not condition:
        raise ValueError(label)


@lru_cache(maxsize=256)
def bijections(rows):
    # Enumerate only permutations supported by this relation. A missing row
    # may permit every column, but the other rows still constrain the search.
    return tuple(p for p in product(*rows) if len(set(p)) == len(rows))


def relations(plan, mode):
    _, ij, jk, _, labels, offsets, drops, swap = plan
    n = len(ij)
    original = (ij, jk, tuple(jk[j] for j in ij))
    result = []
    for level, relation in enumerate(original):
        rows = []
        for i, col in enumerate(relation):
            options = {col, (col + offsets[level][i]) % n}
            if ((mode == "one_per_table" and i == drops[level]) or
                    (mode == "no_ik" and level == 2)):
                options = set(range(n))
            rows.append(frozenset(options))
        if mode == "swapped" and level != 1:
            x, y = swap
            require(labels[x] and not labels[y], "swap")
            rows[x], rows[y] = rows[y], rows[x]
        result.append(tuple(rows))
    return result


def supports(plan, mode, method):
    if mode == "old":
        return None
    ij, jk, ik = relations(plan, mode)
    n = len(ij)
    options = [set() for _ in range(n)]
    if method == "joint":
        # Combine only filtered order->attempt and attempt->destination maps.
        # In particular, never enumerate pairs from two dense n! lists.
        for p, q in product(bijections(ij), bijections(jk)):
            if all(q[j] in ik[i] for i, j in enumerate(p)):
                for i, j in enumerate(p):
                    options[j].add((i, q[j]))
    else:
        if method == "separate":
            def projected(rows):
                return tuple(set(columns) for columns in zip(*bijections(rows)))
            ij, jk, ik = map(projected, (ij, jk, ik))
        else:
            require(method == "local", method)
        for i, candidates in enumerate(ij):
            for j in candidates:
                options[j].update((i, k) for k in jk[j] & ik[i])
    require(all(options), ("impossible generated observations", mode, method))
    return options


def rebuild(blocks, waits):
    cells, paired = defaultdict(Counter), defaultdict(Counter)
    statuses = defaultdict(Counter)
    receivers = sha256(b"[")
    seen = set()
    for key, plan, arms in recipes(blocks, waits):
        delayed, _, op, n, mode = key
        _, ij, jk, send_order, labels, *_ = plan
        methods = ("early", "late") if delayed else (*BASELINES, "joint")
        require(key not in seen and sorted(arms) == sorted(("control", *methods)), key)
        require(sorted(send_order) == list(range(n)), key)
        section = "wait" if delayed else mode
        receipts = [(ij.index(j), j, jk[j], op, PAYLOAD[op]) for j in range(n)]
        if seen:
            receivers.update(b",")
        receivers.update(json.dumps(receipts, separators=(",", ":")).encode())
        seen.add(key)
        answers = {}
        for rule in methods:
            answer = supports(plan, mode, "joint" if delayed else rule)
            statuses[section+"."+rule]["unbound" if answer is None else "ok"] += 1
            answers[rule] = answer
        for i, j, k, _, _ in receipts:
            truth = PHASE[op] if labels[i] else 0
            exact = {}
            for rule, answer in answers.items():
                pairs = answer[j] if answer is not None else set()
                exact[rule] = pairs == {(i, k)}
                phases = {PHASE[op] if labels[owner] else 0 for owner, _ in pairs}
                blind = {0, PHASE[op]} if pairs else set()
                for target, possible, correct in (("pair", pairs, (i, k)),
                                                  ("known", phases, truth),
                                                  ("blind", blind, truth)):
                    for part in ("all", "q"+str(truth)):
                        c = cells[".".join((section, rule, target, part))]
                        c["n"] += 1
                        c["correct"] += possible == {correct}
                        c["excluded"] += bool(possible) and correct not in possible
                        c["multiple"] += len(possible) > 1
                        c["unavailable"] += not possible
            if not delayed:
                for other in BASELINES:
                    paired[section+"."+other][exact["joint"], exact[other]] += 1
    receivers.update(b"]")
    require(len(seen) == 75*blocks + 5*waits, "recipe count")
    return cells, paired, statuses, receivers.hexdigest()


def check_timings(data, statuses, paired):
    rows = data["rows"]
    require(data["median_columns"] == ["prepare", "send_and_compute", "delivery",
            "received", "first_control", "first_actual"], "median columns")
    require(data["medians_ns"].keys() == statuses.keys(), "median groups")
    controls = {}
    for group, values in data["medians_ns"].items():
        section, rule = group.split(".")
        require(len(values) == 6 and all(type(x) in (int, float) and math.isfinite(x)
                and x >= 0 and int(2*x) == 2*x for x in values), group)
        prep, calc, delivery, received, control, sent = values
        require(0 < prep <= sent and max(prep, calc, delivery) <= received and
                control > 0 and controls.setdefault(section, control) == control, group)
        if section == "wait":
            require(control >= 320_000_000 and sent >= 320_000_000, group)
            if rule == "late":
                require(prep >= 320_000_000, group)
        for target in TARGETS:
            prefix = group+"."+target+"."
            total = [sum(v) for v in zip(*(rows[prefix+q] for q in PHASES), strict=True)]
            require(total == rows[prefix+"all"], ("phase partition", prefix))
        for phase in ("all", *PHASES):
            pair, known, blind = (rows[group+"."+t+"."+phase] for t in TARGETS)
            require(pair[6] == known[6] == blind[6], ("shared deadline", group, phase))
            require(pair[5] <= known[5] and pair[1]-pair[5] <= known[1]-known[5],
                    ("correct pair implies correct phase", group, phase))
            if rule == "late" or section == "old":
                require(pair[6] == 0, ("unavailable or late", group, phase))
    require(data["paired_names"] == ["only_joint", "only_baseline", "only_joint_strict",
                                    "only_baseline_strict"], "paired columns")
    require(data["paired"].keys() == paired.keys(), "paired groups")
    for group, counts in paired.items():
        section, baseline = group.split(".")
        values = data["paired"][group]
        require(len(values) == 4 and all(type(x) is int and x >= 0 for x in values), group)
        j, b, jt, bt = values
        require((j, b) == (counts[True, False], counts[False, True]), ("paired hits", group))
        joint = rows[section+".joint.pair.all"][5]
        base = rows[group+".pair.all"][5]
        require(0 <= joint-jt == base-bt <= counts[True, True], ("paired strict", group))
        require(max(0, jt-j)+max(0, bt-b)+(joint-jt) <= counts[True, True],
                ("impossible use of shared hits", group))


def verify(data, seal, blocks=48, waits=12):
    cells, paired, statuses, digest = rebuild(blocks, waits)
    require(data["seal"] == seal and seal["blocks"] == blocks and seal["delayed"] == waits
            and seal["rows"] == blocks*75 + waits*5, "seal")
    require(seal["receivers"] == digest, "receiver digest")
    require(data["columns"] == ["n", "correct", "excluded", "multiple", "unavailable",
                                 "strict_correct", "on_time"], "columns")
    require(data["statuses"] == statuses, "statuses")
    rows = data["rows"]
    require(rows.keys() == cells.keys(), "rows")
    for key, expected in cells.items():
        row = rows[key]
        require(len(row) == 7 and all(type(x) is int and x >= 0 for x in row), key)
        require(row[:5] == [expected[k] for k in data["columns"][:5]], ("counts", key))
        n, correct, _, _, unavailable, strict, timely = row
        require(strict <= min(correct, timely) and timely-strict <= n-correct-unavailable,
                ("deadline bounds", key))
    check_timings(data, statuses, paired)
    print("verified", seal["rows"], "batches,", len(cells), "rows,", len(paired),
          "paired groups, receiver digest and timing bounds")
    print("n correct excluded multiple unavailable strict_correct on_time")
    for group in ("partial.local", "partial.separate", "partial.joint", "one_per_table.joint",
                  "no_ik.joint", "swapped.joint", "wait.early", "wait.late"):
        if group in statuses:
            print(group, *rows[group+".pair.all"])


if __name__ == "__main__":
    def read(name):
        return json.loads((HERE / name).read_text(encoding="utf-8"))
    verify(read("results392.json"), read("seal392.json"))
