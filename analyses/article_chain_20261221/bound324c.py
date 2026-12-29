"""Retrospective bounds and real local byte delivery. No new timing measurements.

Run python -I -B bound324c.py. Only the initial owner record and the
requested rows enter the two counterfactual releases. Use later records for
scoring only. Neither arm estimates a client's purpose.
"""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
import json
from multiprocessing import Pipe
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
from phase_assignment_floor import FloorOwner
from phase_assignment_release import Revision
from phase_source_rows import SOURCE, unpack

SEAL = "19f29a25b6689a37efb3ccab1f2b9ac0da358931c863eac62470bafc8f51fadf"


def check(ok, where):
    if not ok:
        raise ValueError(where)


def load(name, expected):
    raw = (HERE / name).read_bytes().replace(b"\r\n", b"\n")
    check(sha256(raw).hexdigest() == expected, name)
    return json.loads(raw)


def index(rows):
    by_job = {r[0]: r for r in rows}
    check(len(rows) == len(by_job) == 2160, "job coverage")
    return by_job


def values(v, j):
    return 100000*v + 13*j + 7, (v+3)*(j+17) + 11


def unpack_rows(payload, v):
    rows = unpack(payload) if payload else ()
    check(all((x, y) == values(v, j) for j, x, y in rows), "payload values")
    return {j: (x, y) for j, x, y in rows}


def issue(job, v, initial, need, core, sender, receiver):
    doc = SOURCE.pack(*(x for j in range(16) for x in values(v, j)))
    # Replay contract: a single local recipient, one sealed version per job.
    owner = FloorOwner(Revision(job, v, 1, initial), 1, core, doc,
                       start=2, end=5, clock=iter((1, 2, 3)).__next__)
    body = owner.delivery.release(owner.key, job, v, 1, need)
    sender.send_bytes(body)
    received = receiver.recv_bytes()
    check(received == body, "local delivery")
    got = unpack_rows(received, v)
    check(set(got) == set(need).intersection(core or ()), "unexpected grant")
    return got


def freeze(records, initial):
    # Apply both counterfactuals to the full input inventory. No selection
    # by case, later grant, purpose, measured latency or recipient outcome.
    output = {}
    reader, writer = Pipe(duplex=False)
    with reader, writer:
        for job, row in records.items():
            v, rows = initial[job]
            need = tuple(row[10])
            check(len(set(need)) == len(need) == 8, "request")
            output[job] = {arm: issue(job, v, rows, need, core, writer, reader)
                           for arm, core in (("fixed", rows[2:]), ("none", None))}
    return output


def lower_bound(pair):
    # Minimize misses plus extra rows separately for each proposed position.
    # Decomposability holds for any common subset of the 16 positions.
    return sum(min(sum(j in useful for useful, _ in pair),
                   sum(j not in assigned for _, assigned in pair))
               for j in range(16))


def run():
    seals = load("seal324b.json", SEAL)["archives"]
    def table(name):
        filename = name + "324b.json"
        return load(filename, seals[filename])

    records = index(table("records"))
    history = defaultdict(list)
    for job, asked, accepted, blocked, issuer, version, revision, rows in table("authority"):
        check(job == issuer and asked <= accepted, "authority binding")
        history[job].append((accepted, Revision(job, version, revision, tuple(rows))))
    check(history.keys() == records.keys(), "owner coverage")
    initial = {}
    for job, entries in history.items():
        when, first = entries[0]
        check(first.number == 1 and when <= records[job][1], "prior assignment")
        initial[job] = first.version, first.rows
    forecasts = freeze(records, initial)
    # Design labels and historical outcomes are opened only after delivery.
    design = index(table("design"))
    outcomes = index(table("outcomes"))
    check(records.keys() == design.keys() == outcomes.keys(), "archive keys")
    sums, groups, mirrors = defaultdict(Counter), defaultdict(dict), defaultdict(dict)
    for job, (_, v, field, case, role, rule, original, _, waiting) in design.items():
        if case not in (8, 9):
            continue
        row = records[job]
        first = tuple(original)
        check((v, first) == initial[job] and row[10] == waiting and row[11] == 1,
              "observation prefix")
        check(row[12:14] == ([1, 1] if rule == 0 else [None, None]), "probe availability")
        core = set(first[2:])
        assignment = set(first)
        accepted = history[job]
        check(len(accepted) == (1 if case == 8 else 2), "amendment")
        for t, revision in accepted:
            check(t < row[8] and revision.version == v and core <= set(revision.rows),
                  "historical compatibility")
            assignment = set(revision.rows)
        want = set(waiting)
        useful = want & assignment
        _, arrival, commit, body, saved = outcomes[job]
        check(row[8] <= arrival <= commit and field in (3, 5), "original return")
        actual = unpack_rows(bytes.fromhex(body), v)
        check(set(actual) == (set(first) if rule == 0 else set()), "original reply")
        check(saved == [[j, actual[j][int(field == 5)]*(j+2)+v] for j in waiting if j in actual],
              "original computation")
        prefix = (v, first, tuple(waiting), rule)
        for arm, delivered in dict(forecasts[job], observed=actual).items():
            got = set(delivered)
            produced = {j: delivered[j][int(field == 5)]*(j+2)+v for j in waiting if j in got}
            check(all(produced[j] == values(v, j)[int(field == 5)]*(j+2)+v for j in produced),
                  "local computation")
            key = (prefix, arm, case)
            check(role not in mirrors[key], "repeated role")
            mirrors[key][role] = (got, produced)
            if role:
                continue
            group = groups[prefix, arm]
            check(case not in group, "repeated case")
            group[case] = useful, assignment, got
            sums[rule, arm].update(jobs=1, required=len(useful), served=len(useful & got),
                                   missing=len(useful - got), extra=len(got - assignment),
                                   all_useful=useful <= got, full=want <= got)
    check(len(mirrors) == 720 and all(x[0] == x[1] for x in mirrors.values()), "purpose leakage")
    for (prefix, arm), cases in groups.items():
        check(set(cases) == {8, 9} and cases[8][2] == cases[9][2], "different decision")
        bound = lower_bound([(u, a) for u, a, _ in cases.values()])
        actual = sum(len(u-g) + len(g-a) for u, a, g in cases.values())
        check(actual >= bound == 2, "pair bound")
        sums[prefix[-1], arm].update(pairs=1, lower=bound)
    # All legal eight-row sets in a sixteen-row document are possible in
    # the unconstrained contract, independently of the two historical cases.
    universe = set(range(16))
    check(not universe.intersection(*combinations(range(16), 8)), "unrestricted")
    for (rule, arm), s in sorted(sums.items()):
        check(s["pairs"] == 40 and s["jobs"] == 80 and s["required"] == 560
              and s["missing"] + s["extra"] >= s["lower"] == 80, "aggregate")
        if arm == "fixed":
            check((s["served"], s["missing"], s["extra"], s["all_useful"], s["full"])
                  == (480, 80, 0, 40, 0), "fixed")
        if arm == "none":
            check(s["missing"] == 560 and not s["extra"], "without promise")
        print(rule, arm, dict(s))
    print("verified 4 archives, 4320 local byte messages, 720 mirrored comparisons")


if __name__ == "__main__":
    run()
