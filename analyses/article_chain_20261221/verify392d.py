"""Reconstruct the one-question experiment by enumerating complete assignments.

Only the design and independent relation helpers from verify392 are shared.
No measured per-item times are recoverable from the published aggregates.
"""
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256
from itertools import product
import json
import math
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture392d import recipes
from verify392 import PAYLOAD, PHASE, PHASES, TARGETS, bijections, relations, require


RULES = ("base", "first", "pairs", "phase")


def schedules(plan, mode):
    ij, jk, ik = relations(plan, mode)
    # Each tuple is indexed by attempt. Its entries are (order, destination).
    return [tuple((p.index(j), k) for j, k in enumerate(q))
            for p, q in product(bijections(ij), bijections(jk))
            if all(q[j] in ik[i] for i, j in enumerate(p))]


def rank_questions(possible, labels):
    """Partition schedules by answer before consulting the actual mapping."""
    def totals(paths):
        fixed, roles = 0, 0
        for column in zip(*paths, strict=True):
            fixed += len(set(column)) == 1
            roles += len({labels[i] for i, _ in column}) == 1
        return fixed, roles

    def metric(values):
        return min(values), Fraction(sum(values), len(values))

    unasked = totals(possible)[1]
    pair_values, phase_values = {}, {}
    improves = False
    for i in range(len(labels)):
        by_response = defaultdict(list)
        for path in possible:
            j, = (j for j, (owner, _) in enumerate(path) if owner == i)
            by_response[j].append(path)
        if len(by_response) < 2:
            continue
        bindings, phases = zip(*(totals(branch) for branch in by_response.values()), strict=True)
        pair_values[i] = metric(bindings)
        phase_values[i] = metric(phases) + metric(bindings)
        improves |= max(phases) > unasked
    # Taking the lowest index on exact ties is explicit, including ties on the mean.
    def best(scores):
        if not scores:
            return None
        highest = max(scores.values())
        return min(i for i, score in scores.items() if score == highest)
    return dict(base=None, first=min(pair_values, default=None), pairs=best(pair_values),
                phase=best(phase_values) if improves else None)


def reconstruct(blocks):
    status = defaultdict(Counter)
    questions = Counter()
    counts = defaultdict(Counter)
    paired = defaultdict(Counter)
    seen = set()
    checksum = sha256(b"[")
    for key, plan, order in recipes(blocks):
        delayed, _, op, n, mode = key
        _, ij, jk, sequence, labels, *_ = plan
        require(key not in seen and sorted(order) == sorted(("control", *RULES)), key)
        require(sorted(sequence) == list(range(n)), key)
        receipts = [(ij.index(j), j, k, op, PAYLOAD[op]) for j, k in enumerate(jk)]
        if seen:
            checksum.update(b",")
        checksum.update(json.dumps(receipts, separators=(",", ":")).encode())
        seen.add(key)
        group = ("deferred." if delayed else "immediate.") + mode
        paths = schedules(plan, mode)
        require(paths, ("empty initial support", key))
        chosen = rank_questions(paths, labels)
        branches = {}
        for rule, query in chosen.items():
            path = group+"."+rule
            questions[path] += query is not None
            # With swapped observations even a true answer can be impossible.
            fits = paths if query is None else [p for p in paths if p[ij[query]][0] == query]
            branches[rule] = fits
            status[path]["ok" if fits else "inconsistent"] += 1
        for i, j, k, _, _ in receipts:
            truth = PHASE[op] if labels[i] else 0
            hits = {}
            for rule, fits in branches.items():
                pairs = {p[j] for p in fits}
                phases = {PHASE[op] if labels[h] else 0 for h, _ in pairs}
                blind = {0, PHASE[op]} if pairs else set()
                hits[rule] = phases == {truth}
                for target, options, expected in (("pair", pairs, (i, k)), ("known", phases, truth),
                                                  ("blind", blind, truth)):
                    for part in ("all", "q"+str(truth)):
                        c = counts[".".join((group, rule, target, part))]
                        c["n"] += 1
                        c["correct"] += options == {expected}
                        c["excluded"] += bool(options) and expected not in options
                        c["multiple"] += len(options) > 1
                        c["unavailable"] += not options
            for other in RULES[:-1]:
                paired[group+"."+other][hits["phase"], hits[other]] += 1
    checksum.update(b"]")
    require(len(seen) == 120*blocks, "batches")
    return counts, paired, questions, status, checksum.hexdigest()


def audit_times(data, status, pairs):
    rows = data["rows"]
    medians = data["medians_ns"]
    require(medians.keys() == status.keys(), "median groups")
    require(data["median_columns"] == ["prepare", "send_and_compute", "delivery", "received",
                                       "first_control", "first_actual"], "median columns")
    controls = {}
    for arm, values in medians.items():
        section = arm.rsplit(".", 1)[0]
        require(all(type(v) in (int, float) and math.isfinite(v) and v >= 0
                    and int(v*2) == v*2 for v in values), arm)
        start, compute, delivery, received, control, sent = values
        require(0 < start <= sent and max(start, compute, delivery) <= received and
                control > 0 and controls.setdefault(section, control) == control, arm)
        if section.startswith("deferred."):
            require(min(control, sent) >= 5_000_000, ("premature send", arm))
        for target in TARGETS:
            prefix = arm+"."+target+"."
            totals = [sum(col) for col in zip(*(rows[prefix+q] for q in PHASES), strict=True)]
            require(totals == rows[prefix+"all"], ("partition", prefix))
        for part in ("all", *PHASES):
            a, b, blind = (rows[arm+"."+target+"."+part] for target in TARGETS)
            require(a[6] == b[6] == blind[6], ("shared deadline", arm, part))
            require(a[5] <= b[5] and a[1]-a[5] <= b[1]-b[5], ("pair implies role", arm, part))
    require(data["paired_names"] == ["only_phase", "only_baseline", "only_phase_strict",
                                     "only_baseline_strict"], "paired columns")
    require(data["paired"].keys() == pairs.keys(), "paired groups")
    for group, c in pairs.items():
        values = data["paired"][group]
        require(all(type(x) is int and x >= 0 for x in values), group)
        p, b, pt, bt = values
        require(p == c[True, False] and b == c[False, True], ("paired counts", group))
        ours = rows[group.rsplit(".", 1)[0]+".phase.known.all"][5]
        other = rows[group+".known.all"][5]
        shared = ours-pt
        require(shared == other-bt and shared >= 0, ("timed agreement", group))
        require(shared+max(0, pt-p)+max(0, bt-b) <= c[True, True], ("shared bound", group))


def verify(data, seal, blocks=12):
    cells, paired, queries, status, digest = reconstruct(blocks)
    require(data["seal"] == seal and seal["blocks"] == blocks and seal["rows"] == blocks*120,
            "seal")
    require(seal["receivers"] == digest, "receivers")
    require(data["columns"] == ["n", "correct", "excluded", "multiple", "unavailable",
                                 "strict_correct", "on_time"], "columns")
    require(data["queries"] == dict(queries), "queries")
    require(data["statuses"] == status, "batch statuses")
    rows = data["rows"]
    require(rows.keys() == cells.keys(), "summary groups")
    for key, c in cells.items():
        row = rows[key]
        require(len(row) == 7 and all(type(x) is int and x >= 0 for x in row), key)
        require(row[:5] == [c[col] for col in data["columns"][:5]], ("counts", key))
        n, hits, _, _, unavailable, strict, timely = row
        require(strict <= min(hits, timely) and timely-strict <= n-hits-unavailable,
                ("timed subset", key))
    audit_times(data, status, paired)
    print("verified", seal["rows"], "batches,", len(cells), "rows,", len(paired),
          "paired groups,", len(queries), "query totals, receiver digest and timing bounds")
    print("arm queries | known: n correct excluded multiple unavailable strict_correct on_time")
    for group in sorted(queries):
        if ".partial." in group or group.endswith(".phase"):
            print(group, queries[group], *rows[group+".known.all"])


if __name__ == "__main__":
    def read(name):
        return json.loads((HERE / name).read_text(encoding="utf-8"))
    verify(read("results392d.json"), read("seal392d.json"))
