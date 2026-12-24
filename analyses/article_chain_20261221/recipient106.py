"""Retrospective bounds on the frozen recipient trial. No classifier training or live calls."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / "experiments/article2-attack-state-lab-v02"
        / "workflow_phase_review/change_trial/eve_recipient_measured")
INDEX = "f1dd21f1c1503e6b308f0c8df46fdba56fccb94d467a1e0302b55e20a168c683"
LIMIT = 250_000_000
ROLES = (0, 3, 5)
VIEWS = {"grant": (0, 1), "neighbour": (0, 1, 4), "own": (0, 1, 2, 3),
         "paired": (0, 1, 2, 3, 4)}


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def pinned(path, digest):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == digest, "changed archive file " + path.name)
    return data


def identity(row):
    return tuple(row[k] for k in ("session", "task", "version", "operation"))


def secondary(row, grant):
    part = row["part"]
    require(identity(row) == identity(grant) and row["slot"] == grant["slot"]
            and row["resource"] == grant["resource"] and part in (1, 2), "bad prefix binding")
    raw = bytes(range(64 * part - 64, 64 * part))
    widths = {raw.hex(): 16, bytes(v for j, v in enumerate(raw) if j % 16 < 4).hex(): 4}
    outputs = {recipient: widths[data] for recipient, data in row["products"]}
    require(len(outputs) == len(row["products"]) and outputs.get(grant["primary"]) == grant["width"]
            and set(outputs) <= {grant["primary"], grant["second"]}, "unexpected recipient bytes")
    return outputs.get(grant["second"], 0)


def feature(grant, own, other, tick):
    # Pre-validated bindings. No phase, lane, version, clock, address or mode in the signature.
    require(len(own) == 2 and own[0][0] <= own[1][0] < tick
            and other and other[0][0] < tick, "missing or late observation")
    return grant["width"], grant["mirror"], own[0][1], own[1][1], other[0][1]


def roster(jobs):
    mates = {}
    for job in jobs:
        s, (a, b) = job["session"], job["tasks"]
        for version in (1, 2):
            for task, mate in ((a, b), (b, a)):
                triple = s, task, version
                require(triple not in mates, "duplicate task")
                mates[triple] = s, mate, version
    return mates


def observe(block, pins, used):
    def load(name):
        return pinned(ROOT / block / name, pins[name])

    def lines(name):
        return map(json.loads, load(name + ".jsonl").splitlines())

    def unique(value):
        require(value and value not in used, "repeated identifier")
        used.add(value)

    public = json.loads(load("public.json"))
    frozen = json.loads(load("frozen.json"))
    require(public["truth_sha256"] == pins["truth.jsonl"], "assignment pin")
    for name in ("grants", "predictions", "calls"):
        require(frozen["pins"][name] == pins[name + ".jsonl"], "freeze pin")
    jobs = public["jobs"]
    mates = roster(jobs)
    require(len(jobs) == 81 and len(mates) == 324, "incomplete design")
    for job in jobs:
        unique(job["session"])
        for task in job["tasks"]:
            unique(task)
    by_task, grants, clocks = {}, {}, {}
    for g in lines("grants"):
        key = identity(g)
        require(key[:3] in mates and key[:3] not in by_task and g["resource"] == "file"
                and g["width"] in (4, 16) and type(g["mirror"]) is bool, "bad grant")
        for field in ("operation", "slot", "primary", "second"):
            unique(g[field])
        by_task[key[:3]] = key
        grants[key] = g
    for p in lines("predictions"):
        key = identity(p)
        require(key in grants and key not in clocks and p["resource"] == "file", "bad decision key")
        start, tick, issued, received = (p[f + "_ns"] for f in ("start", "tick", "issued", "received"))
        require(start <= grants[key]["registered_ns"] < tick <= issued <= received
                <= min(frozen["frozen_ns"], start + LIMIT), "bad observation deadline")
        clocks[key] = start, tick, received
    require(by_task.keys() == mates.keys() and grants.keys() == clocks.keys(), "missing decisions")

    prefix, reads, third_sent = defaultdict(list), defaultdict(list), {}
    journals = {name: lines(name) for name in ("reader", "open")}
    for call in lines("calls"):
        peer = call["peer"]
        if peer not in journals:
            continue
        row = call["reply"]
        require(row == next(journals[peer], None), "independent journal mismatch")
        if peer == "reader" and row["op"] == "close":
            continue
        key = identity(row)
        g = grants[key]
        start, tick, received = clocks[key]
        sent, arrived = call["sent_ns"], call["arrived_ns"]
        require(sent <= arrived and row["resource"] == g["resource"]
                and all(row[k] == call["request"][k] for k in ("session", "task", "nonce")),
                "request mismatch")
        if peer == "reader":
            part = row["parts"]
            require(part == len(reads[key]) and (row["op"] == "begin" and sent == start if part == 0
                    else row["op"] == "deliver" and (part < 3 or sent > received)), "reader chronology")
            reads[key].append(arrived)
            if part == 3:
                third_sent[key] = sent
        else:
            part = row["part"]
            require(1 <= part <= 3 and part == len(reads[key]) - 1 == len(prefix[key]) + 1
                    and reads[key][part] <= sent and g["registered_ns"] <= sent and row["slot"] == g["slot"],
                    "receiver order")
            if part < 3:
                require(arrived < tick, "late prefix")
                prefix[key].append((arrived, secondary(row, g)))
            else:
                prefix[key].append((arrived, None))  # Only an audit of coverage.
    require(all(next(j, None) is None for j in journals.values())
            and all(len(prefix[k]) == 3 and len(reads[k]) == 4 for k in grants), "missing receipts")
    observed = {}
    for key, g in grants.items():
        mate = by_task[mates[key[:3]]]
        require(clocks[key][1] < third_sent[mate], "neighbour no longer concurrent")
        observed[key] = feature(g, prefix[key][:2], prefix[mate][:1], clocks[key][1])
    require(len({x[:2] for x in observed.values()}) == 1, "block is split across grants")
    return jobs, by_task, observed, max(end - start for start, _, end in clocks.values())


def score_rows(jobs, by_task, observed, labels):
    require(Counter(tuple(row["bits"]) for row in labels) == Counter(product(ROLES, repeat=4)),
            "incomplete factorial labels")
    samples = []
    for job, row in zip(jobs, labels, strict=True):
        require(row == dict(job, bits=row["bits"]), "misaligned answer key")
        for i, phase in enumerate(row["bits"]):
            key = by_task[job["session"], job["tasks"][i % 2], 1 + i // 2]
            samples.append((observed[key], phase))
    require(Counter(p for _, p in samples) == Counter({p: 108 for p in ROLES}), "imbalance")
    return samples


def enumerate_choices(cells):
    """One grant family, one rule across blocks. A non-singleton can safely retain all phases."""
    totals = sum(cells.values(), Counter())
    choices = []
    for counts in cells.values():
        phases = sorted({q for _, q in counts})
        choices.append(phases if len(phases) == 1 else phases + [None])
    best, repair = 0, totals.total()
    for decisions in product(*choices):
        hits, errors = Counter(), Counter()
        for decision, counts in zip(decisions, cells.values(), strict=True):
            if decision is not None:
                for group, n in counts.items():
                    (hits if decision == group[1] else errors)[group] += n
        if all(errors[k] <= n // 20 for k, n in totals.items()):
            best = max(best, hits.total())
        # An oracle may repair errors first, gaining a hit and saving one exclusion simultaneously.
        repair = min(repair, sum(max(0, (4*n+4)//5 - hits[k], errors[k] - n//20)
                                 for k, n in totals.items()))
    return best, repair


def bounds(samples, indices):
    # Split by visible grant only. Each block belongs to exactly one grant.
    families = defaultdict(lambda: defaultdict(Counter))
    for block, rows in samples.items():
        require(len({x[:2] for x, _ in rows}) == 1, "mixed grant family")
        for x, q in rows:
            families[x[:2]][tuple(x[i] for i in indices)][block, q] += 1
    ceiling = capped = extra = count = mixed = 0
    pair = Counter()
    for family in families.values():
        for group in family.values():
            counts = Counter()
            for (_, q), n in group.items():
                counts[q] += n
            count += 1
            mixed += int(len(counts) > 1)
            ceiling += max(counts.values())
            for a, b in ((0, 3), (0, 5), (3, 5)):
                pair[f"q{a}_q{b}"] += max(counts[a], counts[b])
        upper, repair = enumerate_choices(family)
        capped += upper
        extra += repair
    return dict(cells=count, mixed_cells=mixed, upper_hits=ceiling, pair_upper_hits=dict(pair),
                upper_hits_at_exclusion_cap=capped, min_ideal_extra_answers=extra)


def run():
    pins = json.loads(pinned(ROOT / "index.json", INDEX))
    require(sorted(pins) == list("abcdefghijkl"), "unexpected blocks")
    used = set()
    observed = {b: observe(b, pins[b], used) for b in sorted(pins)}
    # Freeze all feature rows before opening the first answer key.
    seal = sha256(json.dumps([[b, sorted(features.items())] for b, (_, _, features, _) in observed.items()],
                            separators=(",", ":")).encode()).hexdigest()
    samples = {}
    for block, (jobs, by_task, features, _) in observed.items():
        raw = pinned(ROOT / block / "truth.jsonl", pins[block]["truth.jsonl"])
        samples[block] = score_rows(jobs, by_task, features, list(map(json.loads, raw.splitlines())))
    return dict(archive_sha256=INDEX, features_sha256=seal, retrospective=True, blocks=len(samples),
                sessions=sum(len(j) for j, *_ in observed.values()), operations=sum(map(len, samples.values())),
                archived_max_received_from_start_ns=max(r[-1] for r in observed.values()), limit_ns=LIMIT,
                per_role_per_block=dict(total=108, minimum_hits=87, maximum_exclusions=5),
                minimum_hits=87*3*len(samples), pair_total=216*len(samples),
                views={name: bounds(samples, indices) for name, indices in VIEWS.items()})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result = run()
    path = HERE / "recipient106_result.json"
    if args.write:
        with path.open("x", encoding="utf-8", newline="\n") as out:
            json.dump(result, out, indent=2, sort_keys=True)
            out.write("\n")
    else:
        require(json.loads(path.read_text(encoding="utf-8")) == result, "aggregate mismatch")
    print("recipient106 verified", result["operations"])
