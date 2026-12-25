"""Audit outcome totals in the four pinned, sanitized Lightcap tables.

The online step receives only a closed group, visible audit outcomes and a
summary. Exact row-level outcomes are retained locally for retrospective scoring.
No source identifiers or row-level times are written to the output.
"""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
from phase_request_total import Window, Total, reconcile

SEC = 1_000_000_000
BUDGET = SEC // 4
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
BASE = "https://huggingface.co/datasets/Lightcap/agent-runtime-telemetry-small/resolve/"
REV = "13594c46a48c49381c9279f7fb9b74ddb0ffabf6"
PINS = {
    "operations": "9fb8a1b19d5ae1f439fa8c3a09a45e8965801fd85937ef424788467dc7700655",
    "operation_events": "4db53085f861baff539e12c1a238dc82ec840d881f7b6ca02c488f3d70e96584",
    "audit_records": "44c223bf1fdb2817ce461c2cbf650f31723fe1a7008d41d7686535eff87f5f9d",
    "artifact_records": "a1e02f24eb11596dd12ca2e59f4be88b24872b1727c1b96bdc8463b268c1dd92",
}


@dataclass(frozen=True)
class Request:
    tool: str
    registered: int
    last_record: int
    outcome: bool | None


@dataclass(frozen=True)
class Execution:
    tool: str
    registered: int
    started: int
    last_record: int
    state: str


def require(ok):
    if not ok:
        raise ValueError("Unexpected Lightcap schema, timing or outcome")


def tick(text):
    value = datetime.fromisoformat(text)
    require(value.utcoffset() == EPOCH.utcoffset())
    elapsed = value - EPOCH
    return (elapsed.days * 86400 + elapsed.seconds) * SEC + elapsed.microseconds * 1000


def load(name, fields):
    import polars as pl
    with urlopen(f"{BASE}{REV}/data/{name}.parquet", timeout=45) as f:
        data = f.read(3_000_000)
    require(sha256(data).hexdigest() == PINS[name])
    if name == "artifact_records":
        require({"operation_id", "request_id"}.isdisjoint(pl.read_parquet_schema(BytesIO(data))))
    return pl.read_parquet(BytesIO(data), columns=fields.split()).rows()


def audit_side(records):
    request = {}
    responses = defaultdict(list)
    for key, ts, kind, status, tool in records:
        require(key and tool)
        if kind == "mcp_tool_request":
            require(key not in request)
            request[key] = (tick(ts), tool)
        else:
            require(kind == "mcp_tool_result" and status in {"ok", "error", "accepted", "running"})
            responses[key].append((tick(ts), status, tool))
    # With no request time, even one orphan prevents proving a window
    # complete for the same tool. Never place it using its response time.
    unmatched = responses.keys() - request.keys()
    uncertain = {tool for key in unmatched for _, _, tool in responses[key]}
    result = {}
    counts = Counter()
    for key, (start, tool) in request.items():
        history = sorted(responses.get(key, ()))
        require(all(name == tool for _, _, name in history))
        times = [start] + [t for t, _, _ in history]
        require(all(a < b for a, b in zip(times, times[1:])))
        require(all(status in {"accepted", "running"} for _, status, _ in history[:-1]))
        last = history[-1][1] if history else "no_reply"
        counts[last] += 1
        result[key] = Request(tool, start, times[-1], {"ok": True, "error": False}.get(last))
    return result, uncertain, dict(audit_rows=len(records), requests=len(request), last=counts,
                                   orphan_keys=len(unmatched), orphan_tools=len(uncertain))


def execution_side(ops, events):
    logs = defaultdict(list)
    for op, timestamp, kind, status in events:
        logs[op].append((tick(timestamp), kind, status))
    require(len(ops) == len(logs) == len({row[0] for row in ops}))
    executions = {}
    repeated = 0
    for op, key, tool, state, created, updated in ops:
        require(op and key and tool and key not in executions and op in logs)
        times = sorted(logs[op])
        start, first, _ = times[0]
        stop, last, status = times[-1]
        require(first == "started" and sum(kind == "started" for _, kind, _ in times) == 1)
        require(len(set(t for t, _, _ in times)) == len(times))
        require({"ok": "completed", "error": "failed", "cancelled": "reconciled"}[state] == last)
        require(status == state and tick(created) <= start < stop and tick(updated) <= stop)
        repeated += sum(kind in {"completed", "failed", "reconciled"} for _, kind, _ in times) > 1
        executions[key] = Execution(tool, tick(created), start, stop, state)
    return executions, dict(executions=len(ops), events=len(events), multiple_end_events=repeated)


def groups(requests, executions, uncertain, width, use_start=False):
    left, right = defaultdict(set), defaultdict(set)
    for key, request in requests.items():
        left[request.tool, request.registered // width].add(key)
    for key, op in executions.items():
        registered = op.started if use_start else op.registered
        right[op.tool, registered // width].add(key)
    stats = Counter(eligible=0, unequal=0, execution_only=0, audit_only=0, orphan_same_tool=0)
    complete = []
    for group in sorted(left.keys() | right.keys()):
        tool, slot = group
        lkeys, rkeys = left[group], right[group]
        if not lkeys:
            why = "execution_only"
        elif not rkeys:
            why = "audit_only"
        elif lkeys != rkeys:
            why = "unequal"
        elif tool in uncertain:
            why = "orphan_same_tool"
        else:
            why = "eligible"
            complete.append((slot, sorted(lkeys)))
        stats[why] += 1
        stats[why + "_requests"] += len(lkeys)
        stats[why + "_executions"] += len(rkeys)
    stats["union"] = len(left.keys() | right.keys())
    return stats, complete


def selected(requests, complete, mode):
    # Rank across all eligible windows at this width. Never count a missing
    # final reply as a member of the sequence of observed terminal replies.
    rows = sorted((requests[k].registered, k) for _, keys in complete
                  for k in keys if requests[k].outcome is not None)
    require(len({t for t, _ in rows}) == len(rows))
    return {k for _, k in {"none": [], "tenth": rows[9::10], "all": rows}[mode]}


def tables():
    requests, uncertain, audit = audit_side(
        load("audit_records", "request_id created_at_utc kind status tool"))
    executions, ops = execution_side(
        load("operations", "operation_id request_id tool_name status created_at_utc updated_at_utc"),
        load("operation_events", "operation_id event_time_utc event_type status"))
    artifacts = len(load("artifact_records", "record_id"))
    common = requests.keys() & executions.keys()
    require(all(requests[k].tool == executions[k].tool for k in common))
    counts = dict(**audit, **ops, artifacts=artifacts, paired=len(common),
                  paired_start_before_audit=sum(executions[k].started < requests[k].registered
                                                for k in common))
    return requests, executions, uncertain, counts


def evaluate(requests, executions, complete, width, mode):
    hidden = selected(requests, complete, mode)
    reasons = Counter(complete=0, ambiguous=0, resolved=0, conflicting_status=0)
    delays = []
    summary = {name: Counter(n=0, correct=0, wrong=0, unresolved=0, ok=0,
                            correct_before_250ms=0, correct_before_250ms_from_start=0,
                            multi=0, correct_multi=0)
               for name in ("hidden", "natural")}
    for i, (slot, keys) in enumerate(complete):
        window = Window(str(i + 1), slot * width, (slot + 1) * width)
        known = {k: None if k in hidden else requests[k].outcome for k in keys}
        closed = max(window.stop, max(requests[k].last_record for k in keys),
                     max(executions[k].last_record for k in keys))
        total = Total(window, tuple(keys), sum(executions[k].state == "ok" for k in keys), closed)
        # A visible contradiction vetoes a summary. Do not select windows
        # on agreement with a held-out bit, even retrospectively.
        if any(known[k] is not None and known[k] != (executions[k].state == "ok") for k in keys):
            reason, updates = "conflicting_status", {}
        else:
            reason, updates = reconcile(window, known, total, closed + 1)
            require(reason in {"resolved", "ambiguous", "complete"})
        reasons[reason] += 1
        for k in keys:
            age = closed - requests[k].registered
            age_from_start = closed - executions[k].started
            delays.append((age, age_from_start))
            if known[k] is not None:
                continue
            artificial = k in hidden
            row = summary["hidden" if artificial else "natural"]
            row["n"] += 1
            row["multi"] += len(keys) > 1
            if not artificial:
                row["reference_" + executions[k].state] += 1
            if k not in updates:
                row["unresolved"] += 1
                continue
            row["ok"] += updates[k]
            expected = requests[k].outcome if artificial else executions[k].state == "ok"
            if updates[k] != expected:
                row["wrong"] += 1
                continue
            row["correct"] += 1
            row["correct_multi"] += len(keys) > 1
            row["correct_before_250ms"] += age < BUDGET
            row["correct_before_250ms_from_start"] += age_from_start < BUDGET
    return dict(**summary, groups=reasons), dict(
        n=len(delays), before_250ms=sum(t < BUDGET for t, _ in delays),
        before_250ms_from_start=sum(t < BUDGET for _, t in delays),
        min_ns=min((t for t, _ in delays), default=None),
        max_ns=max((t for t, _ in delays), default=None))


def run():
    requests, executions, uncertain, counts = tables()
    report = dict(revision=REV, parquet_sha256=PINS, counts=counts, windows={})
    for seconds in (1, 60):
        width = seconds * SEC
        stats, complete = groups(requests, executions, uncertain, width)
        started_stats, started = groups(requests, executions, uncertain, width, True)
        modes = {}
        for mode in ("none", "tenth", "all"):
            modes[mode], timing = evaluate(requests, executions, complete, width, mode)
        report["windows"][str(seconds)] = dict(
            registration=stats, alternative_started=started_stats,
            same_eligible_membership_as_started=complete == started,
            group_sizes=Counter(str(len(keys)) for _, keys in complete),
            timing=timing, masks=modes)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="create aggregate file once")
    args = parser.parse_args()
    output = Path(__file__).with_suffix(".json")
    document = json.dumps(run(), sort_keys=True, indent=2) + "\n"
    if args.write:
        with output.open("x", encoding="utf-8", newline="\n") as f:
            f.write(document)
    elif output.read_text(encoding="utf-8") != document:
        raise SystemExit("Lightcap aggregate mismatch")
    print("Lightcap aggregates verified" if not args.write else "Lightcap aggregates saved")
