"""Independent, read-only cross-check of the two 285 ledgers (Python 3.12).

Run with no arguments, or pass the observations and applications paths in
that order. JSON goes to stdout. This verifies linked records, not SQL text,
model inputs, or live timing outside the logged clock domain.
"""
from argparse import ArgumentParser
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import zlib


HERE = Path(__file__).resolve().parent
LIMIT_NS = 250_000_000
# SELECT present with [neither, first only, second only, both].
TRACES = {(0, 1, 0, 1): 0, (0, 0, 1, 1): 1, (0, 1, 1, 1): None,
          (1, 1, 1, 1): None}
GROUPS = set(product((4096, 65536), range(1, 5)))


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def no_duplicates(items):
    record = dict(items)
    check(len(record) == len(items), "duplicate JSON key")
    return record


def load(path):
    raw = path.read_bytes().replace(b'\r\n', b'\n')  # canonical Git line ending
    decoder = zlib.decompressobj()
    decoded = decoder.decompress(b64decode(raw.strip(), validate=True))
    check(decoder.eof and not decoder.unused_data, "incomplete or concatenated archive")
    obj = json.loads(decoded, object_pairs_hook=no_duplicates)
    check(isinstance(obj, dict), "expected mapping")
    return obj, sha256(raw).hexdigest()


def key(value):
    return (type(value) is str and bool(value.strip())) or type(value) is int


def sql_reference(ledger, tasks):
    n, mode, block = (ledger[k] for k in ("n", "mode", "block"))
    check(all(type(x) is int for x in (n, mode, block)) and
          (n, mode) in GROUPS and 0 <= block < 32, "design")
    trace = tuple(ledger["trace"])
    check(all(type(x) is int for x in trace) and trace in TRACES, "unexpected SQL trace")
    side = TRACES[trace]
    check((mode in (1, 2) and side is not None) or
          (mode == 3 and trace == (0, 1, 1, 1)) or
          (mode == 4 and trace == (1, 1, 1, 1)), "trace inconsistent with mode")
    updates = ledger["updates"]
    expected = n * (n + 1) // 2
    check(type(ledger["total"]) is int and ledger["total"] == expected, "sum")
    check(len(updates) == 2 and len({u[0] for u in updates}) == 2, "update count")
    for task, prior, after in updates:
        check(key(task) and task in tasks and prior is not None and
              type(after) is int and after == expected, "recipient or new value")
    check(updates[0][1] == updates[1][1], "prior values differ")
    return side


def timing(row, ledger):
    prepare, sent, at, issued, received, begin, end = (
        row[k] for k in ("prepare", "sent", "at", "issued", "received", "begin", "end"))
    before, after = row["controls"]
    applied = ledger["applied"]
    stamps = (prepare, sent, at, issued, received, begin, end, before, after, applied)
    check(all(type(t) is int and t > 0 for t in stamps), "nanosecond clocks")
    check(prepare <= sent <= at <= issued < received and sent <= begin < end and
          max(received, end) <= applied, "inconsistent clocks")
    elapsed = received - prepare
    counters = dict(received_before_begin=received < begin,
                    received_before_end=received < end,
                    received_before_application=received < applied,
                    within_limit=elapsed <= LIMIT_NS,
                    faster_than_both=elapsed < min(before, after))
    for label, start in (("prepare", prepare), ("sent", sent), ("at", at)):
        delay = received - start
        counters["strict_" + label] = (
            delay <= LIMIT_NS and received < end and delay < min(before, after))
    return counters


def initiator(prediction, tasks, side):
    check(prediction is None or (key(prediction) and prediction in tasks),
          "unknown task in prediction")
    if side is None:
        return "unsupported" if prediction is not None else "abstained"
    if prediction is None:
        return "uncertain"
    return "correct" if prediction == tasks[side] else "excluded"


def inspect(row, ledger):
    check(all(row[k] == ledger[k] for k in ("session", "token", "tasks")), "link")
    tasks = row["tasks"]
    check(isinstance(tasks, list) and len(tasks) == 2 and len(set(tasks)) == 2
          and all(key(k) for k in (*tasks, row["session"], row["token"])), "identifiers")
    check(type(row["rev"]) is int, "invalid revision")
    side = sql_reference(ledger, tasks)
    timing_counts = timing(row, ledger)
    answer, mask = row["answer"]
    token, rev, value, phases = row["delivered"]
    check(type(rev) is int and type(phases) is int and type(mask) is int
          and 0 < mask < 64 and key(token)
          and (token, rev, value, phases) == (row["token"], row["rev"], answer, mask),
          "answer differs at consumer")
    check(row["old"] == [3, 3], "old occupancy estimate")
    outcome = initiator(value, tasks, side)
    fault = {name: initiator(pred, tasks, side) for name, pred in row["faults"].items()}
    check("shared" in fault and len(fault) >= 7, "missing fault controls")
    counts = Counter({k: int(v) for k, v in timing_counts.items()})
    counts["readings"] = 1
    counts[outcome] += 1
    counts["first_" + initiator(tasks[0], tasks, side)] += 1
    counts["old_" + initiator(None, tasks, side)] += 1
    counts["mask_q0"] = int(mask == 1)
    counts["mask_excludes_q0"] = int(not mask & 1)
    counts["mask_ambiguous"] = int(mask.bit_count() > 1)
    counts["mask_ambiguous_retaining_q0"] = int(mask != 1 and mask & 1)
    counts["correct_before_begin"] = int(outcome == "correct" and row["received"] < row["begin"])
    for origin in ("prepare", "sent", "at"):
        strict = counts["strict_" + origin]
        counts["correct_strict_" + origin] = strict * (outcome == "correct")
        counts["q0_strict_" + origin] = strict * (mask == 1)
    return side, counts, fault


def summary(blocks, unique):
    check(set(blocks) == set(range(32)), "missing blocks")
    total = Counter()
    sides = [Counter(), Counter()]
    for rows in blocks.values():
        check(len(rows) == 2, "pair size")
        check({r[0] for r in rows} == ({0, 1} if unique else {None}), "pair balance")
        for side, counts in rows:
            total.update(counts)
            if side is not None:
                sides[side].update(counts)
        total["pairs"] += 1
        for metric in ("correct", "correct_strict_prepare", "correct_strict_sent",
                       "correct_strict_at", "abstained", "mask_q0", "q0_strict_prepare"):
            total["pairs_" + metric] += int(all(r[1][metric] for r in rows))
    result = {"total": total}
    if unique:
        result["sides"] = sides
        result["threshold_by_side"] = [
            s["correct_strict_prepare"] >= 26 and s["excluded"] <= 1 for s in sides]
        result["exact"] = total["correct"] == 64
    else:
        result["exact"] = total["abstained"] == 64
    return result


def verify(observations, applications):
    obs, obs_hash = load(observations)
    app, app_hash = load(applications)
    check(app["observations"] == obs_hash, "wrong observations digest in applications")
    check(isinstance(obs["pins"], dict) and obs["pins"], "missing pins")
    rows, ledger = obs["rows"], app["ledger"]
    check(len(rows) == len(ledger) == 512, "expected 512 shared readings")
    by_group = defaultdict(lambda: defaultdict(list))
    faults = defaultdict(Counter)
    fault_names = set(rows[0]["faults"])
    seen = set()
    for i, (row, facts) in enumerate(zip(rows, ledger, strict=True)):
        try:
            side, counters, controls = inspect(row, facts)
            identity = (row["session"], row["token"])
            check(identity not in seen, "duplicate call")
            seen.add(identity)
            check(set(controls) == fault_names, "inconsistent fault controls")
        except (ValueError, KeyError, TypeError, IndexError) as err:
            raise ValueError(f"record {i}: {err}") from err
        group = facts["n"], facts["mode"]
        by_group[group][facts["block"]].append((side, counters))
        for name, result in controls.items():
            faults[name][result] += 1
    check(set(by_group) == GROUPS, "missing sizes or modes")
    groups = {f"{size}/{mode}": summary(by_group[size, mode], mode <= 2)
              for size, mode in sorted(GROUPS)}
    totals = Counter()
    for entry in groups.values():
        totals.update(entry["total"])
    return {
        "observations_sha256": obs_hash, "applications_sha256": app_hash,
        "groups": groups, "total": totals, "faults": faults,
        "all_ordinary_faults_abstain": all(
            f["abstained"] == f["uncertain"] == 256 for name, f in faults.items()
            if name != "shared"),
        "all_traces_matched": all(g["exact"] for g in groups.values()),
        "timing_and_exclusion_thresholds": all(
            all(g.get("threshold_by_side", [g["exact"]])) for g in groups.values()),
    }


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("observations", type=Path, nargs="?", default=HERE / "observations285.zb64")
    cli.add_argument("applications", type=Path, nargs="?", default=HERE / "applications285.zb64")
    args = cli.parse_args()
    print(json.dumps(verify(args.observations, args.applications), sort_keys=True, indent=2))
