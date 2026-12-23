"""TraceLab v0.0.1. Sweep the event stream without exposing the current call ID to selection.

Only pseudonymous metadata enter the calculation. Python 3.11+, standard library.
The separate interval implementation can reproduce the aggregate tables.
"""
from collections import Counter, defaultdict
from datetime import datetime
import argparse
import gzip
import hashlib
import json
from pathlib import Path


SOURCE = "9d265eae69a31cae203848bea936f018148eed7ca8bf56050c5abe96da0b4e6b"
RULES = ("first", "last", "all", "previous_round")
OUTCOMES = ("correct", "wrong", "multiple_with", "multiple_without", "empty")
SAMPLES = ("eligible", "risk_at_0")
DELAYS = (0, 250)


def ms(timestamp):
    if len(timestamp) != 24 or not timestamp.endswith("Z"):
        raise ValueError("expected UTC with millisecond precision")
    t = datetime.fromisoformat(timestamp)
    return (((t.toordinal()*24 + t.hour)*60 + t.minute)*60 + t.second)*1000 + t.microsecond//1000


class Pending:
    """One stream per scope, no identifier of the newly received result at selection."""

    def __init__(self, delay):
        self.by_id = defaultdict(list)
        self.delay = delay
        self.opened = self.closed = 0

    def before(self, now, starts, replies):
        while self.opened < len(starts) and starts[self.opened][0] < now:
            t, step, key = starts[self.opened]
            self.by_id[key].append((t, step, key))
            self.opened += 1
        while self.closed < len(replies) and replies[self.closed][0] + self.delay < now:
            t, _, key = replies[self.closed]
            # The acknowledgement cannot retire an invocation starting
            # simultaneously with or after the acknowledged result.
            for call in self.by_id.pop(key, ()):
                if call[0] >= t:
                    self.by_id[key].append(call)
            self.closed += 1
        return [call for batch in self.by_id.values() for call in batch]


def select(open_calls, step):
    lo = min((x[0] for x in open_calls), default=None)
    hi = max((x[0] for x in open_calls), default=None)
    return ([x for x in open_calls if x[0] == lo],
            [x for x in open_calls if x[0] == hi],
            open_calls, [x for x in open_calls if x[1] == step - 1])


def grade(selected, actual):
    if not selected:
        return "empty"
    if len(selected) == 1:
        return "correct" if selected[0][2] == actual else "wrong"
    return "multiple_with" if any(k == actual for _, _, k in selected) else "multiple_without"


def process(starts, replies, tools, audit, tables):
    audit["sessions"] += 1
    counts = []
    for side, events, col in [("call", starts, 0), ("result", replies, 1)]:
        events.sort(key=lambda x: x[0])
        left = Counter((k, t) for t, _, k in events)
        right = Counter((item[2], item[col]) for item in tools if item[col] is not None)
        audit[side + "_unmatched_tools"] += (right - left).total()
        audit[side + "_unmatched_events"] += (left - right).total()
        c = Counter(x[2] for x in events)
        counts.append(c)
        audit[side + "_events"] += len(events)
        audit[side + "_repeated_keys"] += sum(n > 1 for n in c.values())
    a, b = counts
    audit["keys"] += len(a.keys() | b.keys())
    audit["result_only_keys"] += len(b.keys() - a.keys())
    audit["call_only_keys"] += len(a.keys() - b.keys())
    audit["repeated_keys"] += sum(n > 1 for n in (a | b).values())
    if not replies:
        return
    earliest = {k: t for t, _, k in reversed(starts)}
    streams = [Pending(delay) for delay in DELAYS]
    for now, step, key in replies:
        open_now = streams[0].before(now, starts, replies)
        audit["results_no_open_call"] += not open_now
        earlier = key in earliest and earliest[key] < now
        audit["results_no_prior_matching_call"] += not earlier
        if a[key] != 1 or b[key] != 1:
            continue
        audit["one_to_one_keys"] += 1
        if not earlier:
            audit["one_to_one_nonpreceding"] += 1
            audit["one_to_one_ties"] += earliest[key] == now
            continue
        audit["eligible"] += 1
        audit["observed_interval_over_250ms"] += now - earliest[key] > 250
        delayed = streams[1].before(now, starts, replies)
        risk = len(open_now) > 1
        audit["risk_at_0"] += risk
        audit["risk_at_250"] += len(delayed) > 1
        pre, post = select(open_now, step), select(delayed, step)
        for rule, x, y in zip(RULES, pre, post, strict=True):
            pair = grade(x, key), grade(y, key)
            tables["eligible", rule][pair] += 1
            if risk:
                tables["risk_at_0", rule][pair] += 1


def summarize(transitions):
    rows = {str(d): dict.fromkeys(OUTCOMES, 0) for d in DELAYS}
    gain = loss = 0
    for (x, y), n in transitions.items():
        rows["0"][x] += n
        rows["250"][y] += n
        gain += n * (x != "correct" and y == "correct")
        loss += n * (x == "correct" and y != "correct")
    def delta(k):
        return rows["250"][k] - rows["0"][k]
    nonempty = delta("wrong") + delta("multiple_without")
    return dict(rows, gain=gain, loss=loss, exclusion_delta_nonempty=nonempty,
                exclusion_delta_including_empty=nonempty + delta("empty"))

def audit(path, field):
    groups = defaultdict(lambda: ([], [], [], set()))
    meta = defaultdict(Counter)
    tables = defaultdict(lambda: defaultdict(Counter))
    with gzip.open(path, "rb") as records:
        for record in records:
            x = json.loads(record)
            p = x["provider"]
            count = meta[p]
            count["rows"] += 1
            count["key_contains_session"] += x["session_id"] in x["trace_key"]
            count["key_contains_round_id"] += x["round_id"] in x["trace_key"]
            if not (x[field] and x["session_id"] and x["user"]):
                raise ValueError("unexpected missing group key")
            starts, replies, methods, sessions = groups[p, x["user"], x[field]]
            sessions.add(x["session_id"])
            for e in x["timing_events"]:
                typ = e["event_type"]
                if typ in ("tool_call", "tool_result"):
                    if not e["tool_call_id"]:
                        raise ValueError("missing event ID")
                    events = starts if typ == "tool_call" else replies
                    events.append((ms(e["timestamp"]), x["round_index"], e["tool_call_id"]))
            for tool in x["tools"]:
                if not tool["tool_call_id"]:
                    raise ValueError("missing tool ID")
                count["tools"] += 1
                end = tool.get("result_at")
                count["result_tools_no_time"] += not end
                methods.append((ms(tool["emitted_at"]), ms(end) if end else None, tool["tool_call_id"]))
    for (p, _, _), (starts, replies, methods, sessions) in groups.items():
        meta[p]["mixed_sessions"] += len(sessions) > 1
        process(starts, replies, methods, meta[p], tables[p])
    for provider in list(meta):
        meta["total"].update(meta[provider])
        for key, c in tables[provider].items():
            tables["total"][key].update(c)
    results = {}
    for p, counts in meta.items():
        for key in ("call_no_id", "result_no_id", "call_no_time", "result_no_time", "tools_no_id",
                    "call_tools_no_time", "key_missing", "session_missing", "user_missing"):
            counts[key] = 0  # required above for this pinned release
        results[p] = {"audit": dict(counts)}
        for sample in SAMPLES:
            block = results[p][sample] = {}
            for rule in RULES:
                block[rule] = summarize(tables[p][sample, rule])
                for delay in DELAYS:
                    if sum(block[rule][str(delay)].values()) != counts[sample]:
                        raise ValueError("denominator mismatch")
    return results


def compare(primary, independent):
    def flatten(obj, prefix=()):
        for k, v in obj.items():
            if isinstance(v, dict):
                yield from flatten(v, prefix + (k,))
            else:
                yield prefix + (k,), v
    x, y = dict(flatten(primary)), dict(flatten(independent))
    for k in sorted(x.keys() | y.keys()):
        if x.get(k) != y.get(k) and not ("audit" in k and x.get(k, 0) == y.get(k, 0) == 0):
            raise ValueError(f"{k}: sweep {x.get(k)}, interval {y.get(k)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with args.archive.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != SOURCE:
            raise ValueError("wrong source release")
    results = {"planned_trace_key": audit(args.archive, "trace_key"),
               "retrospective_session_id": audit(args.archive, "session_id")}
    if args.compare:
        compare(results, json.loads(args.compare.read_text("utf-8-sig")))
    args.output.write_text(json.dumps(results, sort_keys=True, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
