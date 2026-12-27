"""Audit observed EVE reader close receipts and isolated hidden-receipt gaps.

The counterfactual masks one reply at a time from a passive observer only.
The coordinator and reader continue unchanged. A skipped sequence number
does not identify the hidden event. Session here denotes the archived pair
of tasks. Neither a closed task nor a closed pair is assigned an attack phase.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
        / "workflow_phase_review" / "change_trial")
SERIES = ("blind early follow handle linked mandate origin ownership probe "
          "rebind recheck renewal revocation serial slot store use_boundary watch").split()
LIMIT_NS = 250_000_000


def check(ok, where):
    if not ok:
        raise ValueError(f"Inconsistent reader archive at {where}")


def digest(blob):
    # The same LF-normalized input on Windows and Unix checkouts.
    return sha256(blob.replace(b"\r\n", b"\n")).hexdigest()


def read_rows(path, sources):
    data = path.read_bytes()
    sources[path.name] = digest(data)
    return (json.loads(line) for line in data.splitlines())


def read_calls(folder, sources):
    ledgers = [folder / f for f in ("reader.jsonl", "journal.jsonl") if (folder / f).is_file()]
    # In blind and slot journal.jsonl is a separate fragment ledger.
    check(ledgers, folder)
    rows = read_rows(ledgers[0], sources)
    calls = (x for x in read_rows(folder / "calls.jsonl", sources)
             if x.get("peer", "reader") == "reader")
    seen = set()
    local = arrival = -1
    for i, (row, call) in enumerate(zip(rows, calls, strict=True), 1):
        where = (folder.name, i)
        answer, request = call["reply"], call["request"]
        check({"op", "task", "session", "nonce", "local_ns", "seq"} <= row.keys(), where)
        check({"op", "task", "session", "nonce"} <= request.keys(), where)
        for part in (request, row):
            check(all(answer[k] == v for k, v in part.items()), where)
        check(row["nonce"] not in seen and row["seq"] == i, where)
        seen.add(row["nonce"])
        check(local < row["local_ns"], where)
        local = row["local_ns"]
        # Never subtract a server timestamp from a coordinator timestamp.
        check(arrival <= call["sent_ns"] < call["arrived_ns"], where)
        arrival = call["arrived_ns"]
        yield call


def dist(samples):
    ordered = sorted(samples)
    n = len(ordered)
    return dict(n=n, min_ns=ordered[0], max_ns=ordered[-1],
                median_twice_ns=ordered[(n - 1) // 2] + ordered[n // 2],
                under_250ms=sum(t < LIMIT_NS for t in ordered))


def summarize(counts, elapsed):
    return dict(counts=dict(counts), timing={k: dist(v) for k, v in elapsed.items()})


def audit(calls, sessions):
    tasks = defaultdict(list)
    by_session = defaultdict(set)
    operations = set()
    for i, call in enumerate(calls):
        reply = call["reply"]
        sid, task = reply["session"], reply["task"]
        tasks[sid, task].append(i)
        by_session[sid].add(task)
        if reply["op"] == "begin":
            check(reply["operation"] not in operations, i)
            operations.add(reply["operation"])
    check(by_session and sessions.isdisjoint(by_session), "session reuse")
    sessions.update(by_session)
    check(all(len(keys) == 2 for keys in by_session.values()), "task count per session")
    counts = Counter(reader_rows=len(calls), sessions=len(by_session), tasks=len(tasks),
                     operations=len(operations), no_later_sequence=0)
    elapsed = defaultdict(list)
    for (sid, task), indices in tasks.items():
        flow = [calls[i]["reply"] for i in indices]
        check(sum(x["op"] == "close" for x in flow) == 1 and flow[-1]["op"] == "close",
              indices[-1])
        parts = [x for x in flow if x["op"] in {"begin", "deliver", "read"}]
        check(len(parts) == 8 and flow[0]["op"] == "begin", indices[0])
        for pos, part in enumerate(parts):
            version, ordinal = divmod(pos, 4)
            check(part["version"] == version + 1 and part["parts"] == ordinal and
                  (part["op"] == "begin") == (ordinal == 0) and
                  part["operation"] == parts[4 * version]["operation"], indices[0])

        i = indices[-1]
        close = calls[i]
        counts["matched_task_close"] += 1
        elapsed["close_round_trip"].append(close["arrived_ns"] - close["sent_ns"])
        # Hide close at i. The observer sees i-1, and possibly i+1.
        # The hidden send time and true task are used for scoring only.
        if i + 1 == len(calls):
            counts["no_later_sequence"] += 1
            continue
        later = calls[i + 1]
        reply = later["reply"]
        check(reply["seq"] - calls[i - 1]["reply"]["seq"] == 2, i)
        delay = later["arrived_ns"] - close["sent_ns"]
        elapsed["gap_from_hidden_send"].append(delay)
        if reply["session"] == sid:
            check(reply["op"] == "close" and reply["task"] != task, i)
            check(tasks[sid, reply["task"]][0] < i, i)
            # Its close had not even been requested at the first receipt.
            check(later["sent_ns"] > close["arrived_ns"], i)
            counts["sibling_still_open_at_first_close"] += 1
            elapsed["gap_at_sibling_close"].append(delay)
        else:
            check(reply["op"] == "begin" and tasks[reply["session"], reply["task"]][0] == i + 1, i)
            elapsed["gap_at_new_session"].append(delay)
    check(counts["sibling_still_open_at_first_close"] == len(by_session), "sibling")
    check(counts["no_later_sequence"] == 1, "final close")
    check(len(elapsed["gap_from_hidden_send"]) + 1 == len(tasks), "gap count")
    return counts, elapsed


def analyze():
    totals = Counter()
    timings = defaultdict(list)
    series = {}
    sessions = set()
    for name in SERIES:
        folder = ROOT / f"eve_{name}_measured"
        sources = {}
        counts, elapsed = audit(list(read_calls(folder, sources)), sessions)
        series[folder.name] = dict(**summarize(counts, elapsed), files_sha256_lf=sources)
        totals.update(counts)
        for key, values in elapsed.items():
            timings[key].extend(values)
    return dict(series=series, total=summarize(totals, timings),
                script_sha256_lf=digest(Path(__file__).read_bytes()), corporate=None,
                limit_ns=LIMIT_NS, gap_model="hide_one_reply_at_observer_keep_sender_schedule",
                completion_inferred_from_gap=False, phase_accuracy=None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result = analyze()
    output = HERE / "closures229.json"
    if args.write:
        with output.open("x", encoding="utf-8", newline="\n") as out:
            out.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    check(result == json.loads(output.read_bytes()), "published aggregate")
    print(json.dumps(result["total"], sort_keys=True))
