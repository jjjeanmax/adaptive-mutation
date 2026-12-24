"""Diagnostic audit of repeated, chain106. No refitting or use of the labels in the features."""
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score106 as s

NS = 1_000_000_000
PIN = "fc979b622f4ee6a6ff2d90b56f5ccb19ed91dcc2c6b95227e07ef513464de144"
WINDOW = 500_000_000
SELECTED = (0, 50, 150)


def ns(value):
    return Decimal(str(value)) * NS


def signs(history, batch):
    """Last ten score pairs and observations from the last 500 ms, already cut."""
    latest = history[-1]
    supported = latest[22] > 10000
    agreed = any(row[3] == row[4] == 5 for row in history)
    large = Counter(tuple(e["local_ref"]) for e in batch
                    if e["source"] == "http" and e["status"] == 200 and e["bytes"] >= 1024)
    diverse = any(n >= 2 for n in Counter(service for service, _ in large).values())
    repeated = any(n >= 2 for n in large.values())
    return dict(p5=supported, agreed=agreed, large=bool(large), repeated=repeated, diverse=diverse,
                diverse_p5=diverse and supported, agreed_p5=agreed and supported,
                all_three=agreed and supported and diverse)


def prefix(log, k, events, arrival):
    stop = s.START + k*s.STEP
    begin = s.bisect_right(arrival, stop-WINDOW)
    end = s.bisect_left(arrival, stop)
    flags = signs(log[max(0, k-9):k+1], events[begin:end])
    signature = (log[k][3], log[k][4], *flags.values())
    return flags, signature, end


def chronology(events):
    arrival, occurred, maximum = [], [], [-1]
    for event in events:
        a, t = ns(event["received_s"]), ns(event["occurred_s"])
        s.require(0 <= t <= a and (not arrival or arrival[-1] <= a), "event clock")
        arrival.append(a)
        occurred.append(t)
        maximum.append(max(maximum[-1], t))
    for j, t in enumerate(s.bench.DENSE):
        s.require(s.bisect_left(arrival, s.START+j*s.STEP) == s.bisect_left(
            arrival, ns(t)), "disagreement with measured float cutoff")
    return arrival, occurred, maximum


def audit_row(clock, ts, qs, end, stop, seen):
    """Reference timing used only in the audit. No task attribution for individual events."""
    arrival, occurred, maximum = clock
    j = s.bisect_right(ts, end)-1
    s.require(j >= 0 and stop <= end and seen == s.bisect_left(arrival, stop), "audit alignment")
    start = ts[j]
    if start >= stop:
        period = "later_interval"
    elif maximum[seen] >= start:
        period = "visible"
    elif any(x >= start for x in occurred[seen:s.bisect_left(arrival, end)]):
        period = "during_processing"
    else:
        period = "none_by_receipt"
    return j, qs[j], period


def collect(folder):
    source = s.read("chain106_result")
    s.require(source["traces"]["chain"] == PIN == s.sha(s.bench.HERE/"chain106_trace.json"),
              "wrong trace")
    labels = s.r.s.records(folder, "r06")
    streams, rows = set(), []
    for n, (rec, events, log, times, pins, _, _) in enumerate(s.inputs(folder, "chain")):
        if n < 36:
            continue
        uid = rec["run_id"]
        s.require(uid in labels and uid not in streams, "duplicate or unknown stream")
        streams.add(uid)
        profile, ts, qs, normal = labels[uid]
        seq = s.old.replay(log, times, "repeated", pins["repeated"], selector=s.select)
        active = {r[0] for r in s.effective([item[:4] for item in seq], s.r.HORIZON)}
        clock = chronology(events)
        for i, (cut, end, call, off, q) in enumerate(seq):
            if end >= s.r.HORIZON:
                continue
            k = i+off
            s.require(end == times[k] and call == q and end <= cut+s.r.DUE, "deadline")
            flags, signature, seen = prefix(log, k, events, clock[0])
            interval, actual, period = audit_row(clock, ts, qs, end, cut+off*s.STEP, seen)
            if actual != 5 and q not in (0, 4):
                continue
            ms = (i % 4) * 50
            scope = ("other_profiles" if profile != "slower_agent" else
                     "selected" if ms in SELECTED else "slow100")
            rows.append(dict(scope=scope, normal=normal, ms=ms, code=q, truth=actual, signs=flags,
                             signature=signature, period=period, active=cut in active,
                             stream=n, interval=(n, interval), last=(n, k)))
    s.require(streams == labels.keys(), "missing stream")
    return rows


def summary(sample):
    return dict(n=len(sample), streams=len({r["stream"] for r in sample}),
                intervals=len({r["interval"] for r in sample}), last_cuts=len({r["last"] for r in sample}),
                active=sum(r["active"] for r in sample),
                timing=dict(Counter(r["period"] for r in sample)),
                flags=dict(sum_flags(sample)))


def sum_flags(sample):
    totals = Counter()
    for r in sample:
        totals.update(r["signs"])
    return totals


def repair_bound(mistakes, correct):
    """Optimistic ceiling for replacing one fixed output code by q5, per signature."""
    gain = Counter(r["signature"] for r in mistakes)
    cost = Counter(r["signature"] for r in correct)
    return dict(no_new_errors=sum(v for key, v in gain.items() if not cost[key]),
                maximum_net_gain=sum((gain-cost).values()))


def summarize(rows, code):
    group = [r for r in rows if r["code"] == code]
    mistakes = [r for r in group if r["truth"] == 5]
    correct = [r for r in group if r["truth"] == code]
    other = [r for r in group if r["truth"] not in (code, 5)]
    # Find collisions with a correct answer on a different stream.
    support = defaultdict(set)
    for r in correct:
        support[r["signature"]].add(r["stream"])
    collision = sum(bool(support[r["signature"]] - {r["stream"]}) for r in mistakes)
    return dict(wrong_for_q5=summary(mistakes), correct=summary(correct),
                oracle_replacement=repair_bound(mistakes, correct),
                other_errors=summary(other), cross_stream_collision=collision)


def run(folder):
    rows = collect(folder)
    sections = {}
    for scope in ("selected", "slow100", "other_profiles"):
        batch = [r for r in rows if r["scope"] == scope]
        sections[scope] = {f"as_q{q}": summarize(batch, q) for q in (0, 4)}
        for q in (5, 6):
            sections[scope][f"as_q{q}"] = summary([r for r in batch if r["code"] == q])
    focus = [r for r in rows if r["scope"] == "selected" and r["truth"] == 5]
    source = s.read("lag106_result")
    s.require(source["trace"] == PIN, "lag pin")
    offsets = {}
    for item in source["rows"]:
        if item["phase"] != 5:
            continue
        ms = item["offset_ms"]
        batch = [r for r in focus if r["ms"] == ms]
        counts = Counter(r["code"] for r in batch)
        s.require(item["profile"] == "slower_agent" and ms not in offsets and
                  set(counts) == {0, 4, 5, 6} and
                  item["total"] == dict(hit=counts[5], unknown=counts[6], wrong=counts[0]+counts[4])
                  and item["wrong_code"] == dict(q0=counts[0], q4=counts[4]), "lag totals")
        offsets[ms] = {f"as_q{q}": summary([r for r in batch if r["code"] == q]) for q in (0, 4)}
    s.require(tuple(sorted(offsets)) == SELECTED and len(focus) == 651, "selected coverage")
    return dict(trace=PIN, retrospective=True, sections=sections,
                selected_wrong=summary([r for r in focus if r["code"] in (0, 4)]),
                selected_by_offset_ms={str(ms): v for ms, v in offsets.items()},
                all_routine_correct_q0=summary([r for r in rows if r["normal"] and
                                                r["code"] == r["truth"] == 0]))


if __name__ == "__main__":
    folder, *flags = sys.argv[1:]
    result = run(Path(folder))
    s.stats.write("outcome107_result", result, flags)
    print("Verified", result["selected_wrong"]["n"], "wrong answers for q5")
