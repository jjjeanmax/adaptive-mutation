"""Retrospective stream-state checks immediately before direct reads in r06 only."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import random
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import binding108 as b
from binding108 import s, ref, require, clock, SCALE
from held108 import latest, clocks

METHODS = ("agree", "confirm")
H = 24_000_000_000
DUE = 250_000_000


def sources(folder):
    archive = ref.runs(folder, "r06")
    require(len(archive) == 216 and s.STEP == 50_000_000 and s.r.HORIZON == H
            and s.r.DUE == DUE, "schedule")
    for record in archive:
        require(record["clock"] == "common_monotonic_in_one_process"
                and record["observation_end_s"] == 24, "clock scope")
    return archive


def replay(archive, mode):
    """The clean clock is from 102. Loss generators restart at r06 in measure107."""
    if mode == "clean":
        raw, digest = s.r.check_reference(mode)
        trace = s.read("clean102_clock")
        require(trace["prior"] == digest and trace["condition"] == mode and
                s.sha(s.bench.HERE/"clean102_clock.json") == s.read("clean104_result")["trace"],
                "source clocks")
        for (row, _, events), (uid, log), (uid2, measured, hashes) in zip(
                s.stats.streams(archive, mode), raw[36:], trace["runs"][36:], strict=True):
            require(uid == uid2 == row["run_id"], "clean run")
            times = s.r.clock(measured)
            saved = s.r.series(log, times, "agree", hashes["agree"])
            yield row, events, log, [x[2] for x in times], {}, saved, [x[1] for x in times]
        return
    require(mode in ("single", "bursts") and s.sha(s.bench.HERE/(mode+"107_trace.json")) ==
            s.read(mode+"107_result")["trace"], "loss clocks")
    loss, delay = random.Random(1072026), random.Random(1072027)
    for row, (uid, counts, stamp, raw, pins) in zip(archive, s.checked(mode)[36:], strict=True):
        clean, grid, factor = s.bench.transform(row, "clean")
        moved = s.bench.perturb(clean, "sporadic" if mode == "single" else "markov", loss, delay)
        events = s.bench.attach(moved, [row], 1.)
        digest = sha256()
        for _, batch in s.bench.slices(events, grid):
            digest.update(s.bench.pack(batch))
        require(grid == s.bench.DENSE and factor == 1 and uid == row["run_id"] and
                counts == [len(clean), len(clean)-len(events), sum(e["received_s"] >= grid[-1] for e in events)]
                and digest.hexdigest() == stamp, "replay input mismatch")
        log, times, _ = s.timed(raw)
        yield row, events, log, times, pins, None, clocks(raw)["parsed"]


def earliest(events):
    """Earliest possible internal record in a block of overlapping forwarded reads.

    Counters check the recorded peer -> flow -> direct order. No specific
    assignment within an overlapping block is inferred.
    """
    starts = {}
    counts = [0, 0, 0]
    first = None
    prior = -1
    for i, e in enumerate(events):
        stamp = clock(e["occurred_s"])
        require(prior <= stamp <= clock(e["received_s"]), "source record order")
        prior = stamp
        if e["source"] == "flow" and e["bytes"] == 1212:
            role = 1
        elif e["source"] == "http" and e["method"] == "GET" and e["status"] == 200:
            if e["target"] != "peer" and not e["path"].startswith("/relay/"):
                starts[i] = stamp
                continue
            require(e["bytes"] == 1212, "unexpected size")
            role = 0 if e["target"] == "peer" else 2
        else:
            continue
        if first is None:
            first = stamp
        counts[role] += 1
        require(counts[0] >= counts[1] >= counts[2], "broken internal sequence")
        if role == 2:
            starts[i] = first
        if counts[0] == counts[2]:
            first = None
    require(first is None, "unfinished internal sequence")
    return starts


def decisions(log, times, method, pin, saved):
    seq = s.old.replay(log, times, method, pin, selector=s.select)
    if saved is not None and method == "agree":
        require(seq == saved, "archived agree disagreement")
    accepted, _ = latest([(i+off, q) for i, (_, _, _, off, q) in enumerate(seq)], times)
    rows = [(end*SCALE, seq[i][0]*SCALE, (seq[i][0]+seq[i][3]*s.STEP)*SCALE, code)
            for end, i, code in accepted]
    require(all(a[0] < z[0] and a[1] < z[1] for a, z in zip(rows, rows[1:])), "receipt order")
    return seq, rows, [r[0] for r in rows]


def prior(schedule, at, first, phase, stamps, labels):
    """Use only the last answer already delivered strictly before at. No fallback."""
    _, rows, arrivals = schedule
    pos = bisect_right(stamps, at)-1
    require(pos >= 0 and labels[pos] == phase and first <= at < H*SCALE, "wrong reading interval")
    j = bisect_left(arrivals, at)-1
    result = dict(state="none", code=None, match=False, carried=False, strict=False,
                  no_related_record=False, before_internal=False, reentry=False, interval=False)
    if j < 0:
        return result
    at_rx, cut, last, answer = rows[j]
    require(cut <= last <= at_rx < at, "noncausal answer")
    if at >= cut + DUE*SCALE:
        return dict(result, state="expired")
    start = bisect_left(stamps, cut)-1
    require(0 <= start <= pos, "reference before request")
    match = answer == phase
    strict = match and start == pos
    return dict(state="unknown" if answer == 6 else "correct" if match else "wrong",
                code=answer, match=match, strict=strict, interval=start == pos,
                carried=match and start != pos, reentry=match and start != pos and labels[start] == phase,
                no_related_record=strict and last <= first,
                before_internal=strict and at_rx < first)


def add(counts, value):
    counts["n"] += 1
    counts[value["state"]] += 1
    if value["code"] is not None:
        counts["code"+str(value["code"])] += 1
    for flag in ("strict", "carried", "reentry", "interval", "no_related_record", "before_internal"):
        counts[flag] += value[flag]


def pair(summary, left, right, missing, post):
    summary["pairs"] += 1
    summary["missing_afterwards"] += missing
    summary["both_known"] += all(v["code"] not in (6, None) for v in (left, right))
    for k in ("match", "strict", "interval", "no_related_record", "before_internal"):
        summary["both_"+k] += left[k] and right[k]
    summary["before_and_after"] += left["strict"] and right["strict"] and post
    summary["after"] += post
    summary["strict_despite_loss"] += missing and left["strict"] and right["strict"]


def compute(archive, mode, old):
    results = {m: defaultdict(Counter) for m in METHODS}
    prior_rows = 0
    for row, events, log, times, pins, saved, earlier in replay(archive, mode):
        schedule = {m: decisions(log, times, m, pins.get(m), saved) for m in METHODS}
        alternate = {m: decisions(log, earlier, m, pins.get(m), None) for m in METHODS}
        items = ref.reads(row)
        pairs = {q: ref.pairs(items, q, 5) for q in (0, 5)}
        initial = earliest(row["events"])
        stamps = [clock(t["time_s"]) for t in row["truth"]]
        labels = [t["state"] for t in row["truth"]]
        require(all(a < b and q != r for a,b,q,r in zip(stamps, stamps[1:], labels, labels[1:])),
                "unexpected phase boundaries")
        by_id = b.cuts(row, events, items)
        prior_rows += len(items)
        for method, seq in schedule.items():
            out = results[method]
            cache, early_cache, collector_cache = {}, {}, {}
            for item in items:
                e = row["events"][item.event]
                at, collector = clock(e["occurred_s"]), clock(e["received_s"])
                require(bisect_right(stamps, at) == bisect_right(stamps, collector), "label moved")
                k = by_id[item.event]
                require(k is None or (s.START+k*s.STEP)*SCALE > collector, "current read in prefix")
                value = prior(seq, at, initial[item.event], item.phase, stamps, labels)
                cache[item.event] = value
                early = prior(alternate[method], at, initial[item.event], item.phase, stamps, labels)
                early_cache[item.event] = early
                add(out["earlier_clock"], early)
                other = prior(seq, collector, initial[item.event], item.phase, stamps, labels)
                collector_cache[item.event] = other
                add(out["collector"], other)
                add(out["all"], value)
                add(out[f"q{item.phase}"], value)
                if item.phase in (0, 5):
                    add(out[f"q{item.phase}_{item.role}"], value)
                    if e["target"] != "registry":
                        add(out[f"q{item.phase}_{item.role}_application"], value)
            for q, group in pairs.items():
                for a, z in group:
                    require(all(initial[t.event] < clock(row["events"][t.event]["occurred_s"])
                                for t in (a, z)), "unexpected pair shape")
                    received = [by_id[t.event] for t in (a, z)]
                    later = [b.compare(row, item, cut, seq[0], stamps, labels, None)
                             for item, cut in zip((a, z), received)]
                    pair(out[f"pair{q}5"], cache[a.event], cache[z.event],
                         None in received, all(v is not None and v["timely"] for v in later))
                    for comparison, alt in (("earlier_clock",early_cache), ("collector",collector_cache)):
                        out[f"pair{q}5"]["strict_"+comparison] += all(alt[t.event]["strict"] for t in (a,z))
    for m, groups in results.items():
        require(prior_rows == groups["all"]["n"] == 89767, "incomplete direct reads")
        for q in (0, 5):
            pairname = f"pair{q}5"
            post = old[mode]["results"]["r06_"+m][pairname]
            pair_counts = groups[pairname]
            require(pair_counts["pairs"] == post["pairs"] and pair_counts["after"] == post["both_timely"]
                    and pair_counts["missing_afterwards"] == post.get("missing", 0), "pair drift")
        for key, counts in groups.items():
            if "n" in counts:
                require(counts["n"] == sum(counts[k] for k in ("correct","expired","none","unknown","wrong"))
                        and counts["correct"] == counts["strict"] + counts["carried"]
                        and counts["strict"] >= counts["no_related_record"] >= counts["before_internal"],
                        "coverage")
    return {m: dict(groups) for m, groups in results.items()}


def run(root):
    archive = sources(root)
    old = s.read("read108_result")
    return dict(archive=ref.ARCHIVES["r06"][1], retrospective=True,
                modes={mode: compute(archive, mode, old) for mode in b.SCENES})


if __name__ == "__main__":
    folder, *flags = sys.argv[1:]
    result = run(Path(folder))
    s.stats.write("prior109_result", result, flags)
    print("Verified direct r06 reads and both sets of matched pairs.")
