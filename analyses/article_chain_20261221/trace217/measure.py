"""Passive prefix evaluation on public, de-identified TraceLab metadata (Python 3.11+)."""
import argparse
from bisect import bisect_left, insort
from collections import Counter, defaultdict
from datetime import datetime
import gzip
from hashlib import file_digest
import json
from pathlib import Path
from typing import NamedTuple

PIN = "9d265eae69a31cae203848bea936f018148eed7ca8bf56050c5abe96da0b4e6b"
HERE = Path(__file__).parent
CALL, RESULT, USER = "tool_call", "tool_result", "user_message"


def ms(s):
    if len(s) != 24 or not s.endswith("Z"):
        raise ValueError("expected milliseconds in UTC")
    dt = datetime.fromisoformat(s)
    return ((dt.toordinal()*24 + dt.hour)*3600 + dt.minute*60 + dt.second)*1000 + dt.microsecond//1000


class Event(NamedTuple):
    kind: str
    time: int
    key: str | None
    size: int | None


class Row(NamedTuple):
    events: tuple
    totals: tuple
    tools: tuple


def project(row):
    events, tools = [], []
    for e in row["timing_events"]:
        kind = e["event_type"]
        if kind not in (CALL, RESULT, USER):
            continue
        key = None if kind == USER else e["tool_call_id"]
        if kind != USER and not key:
            raise ValueError("event without identifier")
        events.append(Event(kind, ms(e["timestamp"]), key, e["result_chars"] if kind == RESULT else None))
    for t in row["tools"]:
        if t.get("result_at"):
            tools.append((t["tool_call_id"], ms(t["emitted_at"]), ms(t["result_at"]), t["result_chars"]))
    return Row(tuple(events), (row["current_tool_result_count"], row["current_tool_result_chars"],
                               row["current_user_message_count"]), tuple(tools))


def combine(samples):
    # A multiset union across copies of one round. Identical replies within
    # a single copy keep their multiplicity. No preference for longer copies.
    if len(samples) == 1:
        return samples[0]
    union = Counter()
    for batch in samples:
        union |= Counter(batch)
    return tuple(union.elements())


class History:
    """Only earlier rounds and the visible input events of the current one."""
    def __init__(self):
        self.starts = defaultdict(list)
        self.results = defaultdict(list)
        self.times = []
        self.by_time = defaultdict(list)

    def remember(self, index, events):
        for e in events:
            if e.kind == CALL:
                self.starts[e.key].append((index, e.time))
            if e.kind == RESULT:
                self.results[e.key].append(e.time)
                if e.time not in self.by_time:
                    insort(self.times, e.time)
                self.by_time[e.time].append((index, e))

    def earlier(self, key, b):
        return [(i, t) for i, t in self.starts.get(key, ()) if t < b]

    def choose(self, index, inputs, b, delay):
        # No tool-table, final counts or even the identity of B are supplied.
        replies = [e for e in inputs if e.kind == RESULT and e.time + delay < b]
        users = any(e.kind == USER and e.time < b for e in inputs)
        if not replies:
            return "no_result", None
        if len(replies) != 1:
            return "multiple_results", None
        if users:
            return "user_input", None
        e = replies[0]
        if any(t + delay < b for t in self.results.get(e.key, ())):
            return "prior_result_with_same_key", None
        calls = self.earlier(e.key, b)
        if not calls:
            return "no_visible_start", None
        if len(calls) != 1:
            return "multiple_starts", None
        if calls[0][1] >= e.time:
            return "start_not_strictly_earlier", None
        return "selected", (index, e)

    def latest(self, index, inputs, b, delay):
        pos = bisect_left(self.times, b - delay)
        batch = self.by_time[self.times[pos - 1]] if pos else []
        for e in inputs:
            if e.kind != RESULT or e.time + delay >= b:
                continue
            if not batch or e.time > batch[0][1].time:
                batch = [(index, e)]
            elif e.time == batch[0][1].time:
                batch = batch + [(index, e)]
        if not batch:
            return "no_result", None
        if len(batch) != 1:
            return "latest_tie", None
        return "selected", batch[0]


def audit(history, rounds, index, events, b, counts):
    """Retrospective checks. No independent truth about the purpose of a task."""
    rows = rounds[index]
    users = sum(e.kind == USER for e in events)
    replies = [e for e in events if e.kind == RESULT]
    calls = [e for e in events if e.kind == CALL]
    totals = (len(replies), sum(e.size for e in replies), users)
    counts["simultaneous_first_calls"] += sum(e.time == b for e in calls) > 1
    counts["multiple_results"] += len(replies) > 1
    counts["same_time_results"] += len({e.time for e in replies}) != len(replies)
    counts["user_input"] += bool(users)
    counts["mixed_user_and_results"] += bool(users and replies)
    counts["result_at_or_after_B"] += any(e.time >= b for e in replies)
    counts["user_at_or_after_B"] += any(e.kind == USER and e.time >= b for e in events)
    counts["empty_results"] += not replies
    counts["duplicate_rows"] += len(rows) - 1
    counts["multiple_rows"] += len(rows) > 1
    disagree = len(rows) > 1 and any(Counter(row.events) != Counter(events) for row in rows)
    counts["event_conflict"] += disagree
    for j, field in enumerate(("result_count", "result_chars", "user_count")):
        counts[field + "_mismatch"] += any(row.totals[j] != totals[j] for row in rows)
    if len(replies) != 1 or users:
        return "not_sole_input", None
    e = replies[0]
    link = (index, e)
    if disagree or any(row.totals != totals for row in rows):
        return "round_conflict", link
    if e.time >= b:
        return "not_before_B", link
    starts = history.earlier(e.key, b)
    if len(starts) != 1 or starts[0][1] >= e.time:
        return "unresolved_invocation", link
    if any(t < b for t in history.results.get(e.key, ())):
        return "prior_result_with_same_key", link
    i, start = starts[0]
    for row in rounds[i]:
        if [item.time for item in row.events if item.kind == CALL and item.key == e.key] != [start]:
            return "source_round_conflict", link
        matches = [z for z in row.tools if z[:3] == (e.key, start, e.time)]
        if len(matches) != 1 or matches[0][3] != e.size:
            return "tool_link_unconfirmed", link
    return "verified", link


def score_session(rounds, counts, checks, decisions):
    history = History()
    counts["sessions"] += 1
    for i in sorted(rounds):
        rows = rounds[i]
        counts["rows"] += len(rows)
        counts["distinct_rounds"] += 1
        counts["all_extra_rows"] += len(rows) - 1
        events = combine([r.events for r in rows])
        b = min((e.time for e in events if e.kind == CALL), default=None)
        if b is not None:
            counts["rounds_with_B"] += 1
            inputs = tuple(e for e in events if e.kind != CALL and e.time < b)
            selected = {
                f"{label}_{delay}": method(i, inputs, b, delay)
                for label, method in (("current", history.choose), ("latest", history.latest))
                for delay in (0, 250)
            }
            outcome, reference = audit(history, rounds, i, events, b, counts)
            checks[outcome] += 1
            if outcome == "verified":
                counts["verified_with_250ms_margin"] += b - reference[1].time > 250
            for key, (state, candidate) in selected.items():
                d = decisions[key]
                d["states"][state] += 1
                if candidate is None:
                    grade = "missed_verified" if outcome == "verified" else "no_selection_other"
                elif candidate[0] != i:
                    grade = "other_round"
                elif reference is None:
                    grade = "mixed_or_multiple"
                    if any(e.kind == USER for e in events):
                        d["mixed_selection"]["includes_user"] += 1
                    else:
                        d["mixed_selection"]["only_results"] += 1
                elif candidate != reference:
                    raise ValueError("sole result differs from the current input")
                else:
                    grade = "verified" if outcome == "verified" else "sole_unconfirmed"
                d["audit"][grade] += 1
                if candidate and outcome == "verified" and candidate != reference:
                    d["audit_verified_conflict"]["other_selected"] += 1
        history.remember(i, events)


def evaluate(rows):
    groups = defaultdict(dict)
    for x in rows:
        key = (x["provider"], x["user"], x["session_id"])
        idx, uid = x["round_index"], x["round_id"]
        if not all(key) or type(idx) is not int or uid is None:
            raise ValueError("incomplete scope")
        group = groups[key]
        if idx not in group:
            group[idx] = uid, []
        if group[idx][0] != uid:
            raise ValueError("two different round identifiers for the same index")
        group[idx][1].append(project(x))
    counts, checks = Counter(), Counter()
    decisions = defaultdict(lambda: {"states": Counter(), "audit": Counter(),
                                     "mixed_selection": Counter(),
                                     "audit_verified_conflict": Counter()})
    for group in groups.values():
        score_session({i: pair[1] for i, pair in group.items()}, counts, checks, decisions)
    n = counts["rounds_with_B"]
    if sum(checks.values()) != n:
        raise ValueError("unscored rounds")
    for d in decisions.values():
        if sum(d["states"].values()) != n or sum(d["audit"].values()) != n:
            raise ValueError("unscored decisions")
        if sum(d["mixed_selection"].values()) != d["audit"]["mixed_or_multiple"]:
            raise ValueError("mixed count mismatch")
        if d["states"]["selected"] != sum(d["audit"][k] for k in (
                "verified", "sole_unconfirmed", "mixed_or_multiple", "other_round")):
            raise ValueError("selection count mismatch")
        if (d["audit"]["verified"] + d["audit"]["missed_verified"] +
                d["audit_verified_conflict"]["other_selected"]) != checks["verified"]:
            raise ValueError("verified count mismatch")
    return {"counts": counts, "checks": checks, "decisions": decisions}


def run(archive):
    with archive.open("rb") as f:
        if file_digest(f, "sha256").hexdigest() != PIN:
            raise ValueError("unexpected archive")
        f.seek(0)
        with gzip.GzipFile(fileobj=f) as gz:
            return dict(sha256=PIN, **evaluate(map(json.loads, gz)))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    result = run(args.archive)
    if args.verify:
        if result != json.loads((HERE / "counts.json").read_text("utf-8-sig")):
            raise SystemExit("aggregate mismatch")
        print("OK")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
