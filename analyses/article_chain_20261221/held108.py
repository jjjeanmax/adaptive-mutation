"""Passive holding-time audit on the four archived 107 schedules, with two clock readings."""
from bisect import bisect_right
from collections import Counter
from decimal import Decimal, localcontext
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score107 as s
from score107 import require
from phase_early import Early
from phase_history import Evidence
from phase_access import Support
from phase_corroboration import Corroboration
from phase_recheck import Recheck, RecheckReceiver
from phase_schedule import STEP, DUE, UNKNOWN

HORIZON = 24_000_000_000
GRIDS = {"dense": None, "offset0": 0, "offset50": 1, "offset100": 2, "offset150": 3}
CLOCKS = ("parsed", "total")
TASK = ("session00001", "task00000001")
MODES = ("drop", "chain", "single", "bursts")


def clocks(raw):
    """The actual receive() argument and the later end of all verification."""
    result = {k: [] for k in CLOCKS}
    free = 0
    for i, (parsed, total, *_) in enumerate(raw):
        require(0 < parsed <= total, "durations")
        base = max(free, (i+4)*STEP)
        free = base + total
        result["parsed"].append(base+parsed)
        result["total"].append(free)
    return result


def decide(log, stamps, pins):
    """Each pair is (output tick index, code), independent of the receiving clock."""
    out = {}
    for mode in ("repeated", "confirm"):
        seq = s.old.replay(log, stamps, mode, pins.get(mode), selector=s.select)
        out[mode] = [(i+off, q) for i, (_, _, _, off, q) in enumerate(seq)]
    changed = set()
    for i, ((j, old), (k, new)) in enumerate(zip(*out.values(), strict=True)):
        if (j, old) == (k, new):
            continue
        if new == 5:
            require(old == UNKNOWN and j == k == i+2, "unexpected refinement")
            changed.add(i)
        else:
            require(old == 1 and k == j+1 and new in (1, UNKNOWN), "unexpected delay")
    return out, changed


def latest(answers, times, lane=None):
    """An older answer never supersedes a newer request, even after expiry."""
    accepted, status = [], {}
    requests = range(len(answers)) if lane is None else range(lane, len(answers), 4)
    for i in sorted(requests, key=lambda x: (times[answers[x][0]], -x)):
        k, q = answers[i]
        t, cut = times[k], (i+4)*STEP
        require(i <= k <= i+2 and t >= (k+4)*STEP and q in range(7), "packet timing")
        if t >= HORIZON:
            status[i] = "outside"
        elif accepted and accepted[-1][1] > i:
            status[i] = "same_packet" if t == accepted[-1][0] else "older"
        else:
            accepted.append((t, i, q))
            status[i] = "expired" if t >= cut+DUE else "held"
    return accepted, status


def validate_receiver(raw, answers, stamps):
    """Run the actual task filters and dense receiver for every stream with edits."""
    base, evidence = Early("both"), Evidence("sustained")
    access, corroborate, recheck = Support("access"), Corroboration("repeated"), Recheck("confirm")
    receiver = RecheckReceiver()
    accepted, _ = latest(answers["confirm"], stamps["parsed"])
    arrivals = [t for t, _, _ in accepted]
    seen = {k: set() for k in answers}
    for i, (_, _, x, y, p4, p5) in enumerate(raw):
        final = i == len(raw)-1
        tick = i+4
        flags = dict(final=final, available=True)
        a = base.update(TASK, tick, x, y, p4, **flags)
        b = evidence.apply(TASK, tick, x, y, p5, a, **flags)
        c = access.apply(TASK, tick, x, y, p5, b, **flags)
        d = corroborate.apply(TASK, tick, x, y, p5, c, **flags)
        e = recheck.apply(TASK, tick, x, y, p5, d, **flags)
        for mode, messages in (("repeated", d), ("confirm", e)):
            for cut, q, _ in messages:
                require(cut not in seen[mode] and answers[mode][cut-4] == (i, q), "filter disagreement")
                seen[mode].add(cut)
        msg = dict(mode="confirm", tick=tick, final=final, session=TASK[0], task=TASK[1],
                   source="observed" if p5 >= 0 else "empty_window", responses=[list(r) for r in e])
        t = stamps["parsed"][i]
        view = receiver.receive(msg, t)
        if final:
            require(view.reason == "observation_ended", "terminal packet")
        elif t < HORIZON:
            j = bisect_right(arrivals, t)-1
            if j < 0:
                require(view.request_ns is None, "unexpected reply")
                continue
            at, index, q = accepted[j]
            cut = (index+4)*STEP
            expected = (q,) if q != UNKNOWN and t < cut+DUE else tuple(range(6))
            require((view.request_ns, view.received_ns, view.expires_ns, view.possible) ==
                    (cut, at, cut+DUE, expected), "actual receiver discrepancy")
    require(all(len(cuts) == len(raw) for cuts in seen.values()), "incomplete packets")


def split(start, stop, ts, qs):
    """Exact right-continuous intersections with the reference; no rounding at transitions."""
    require(start < stop <= HORIZON and ts[0] <= start and len(ts) == len(qs), "bad interval")
    result = Counter()
    j = bisect_right(ts, start)-1
    while start < stop:
        end = min(stop, ts[j+1]) if j+1 < len(ts) else stop
        require(end > start, "unordered phases")
        result[qs[j]] += end-start
        start = end
        j += 1
    return result


def comparison(start, stop, baseline):
    boundaries = [t for t, _, _ in baseline]
    j = bisect_right(boundaries, start)-1
    result = Counter()
    while start < stop:
        end = min(stop, boundaries[j+1]) if j+1 < len(baseline) else stop
        held = 0
        if j >= 0:
            _, index, q = baseline[j]
            held = max(0, min(end, (index+4)*STEP+DUE)-start)
            if held:
                result["unknown" if q == UNKNOWN else "q"+str(q)] += held
        if held < end-start:
            result["none"] += end-start-held
        start = end
        j += 1
    return result


def inspect(answers, edits, times, ts, qs, lane, counts):
    accepted, status = latest(answers["confirm"], times, lane)
    baseline, _ = latest(answers["repeated"], times, lane)
    following = {index: accepted[j+1][0] if j+1 < len(accepted) else HORIZON
                 for j, (_, index, _) in enumerate(accepted)}
    for index in edits:
        if index not in status:
            continue
        counts["edits"] += 1
        category = status[index]
        counts[category] += 1
        if category == "outside":
            continue
        stamp = times[answers["confirm"][index][0]]
        actual = qs[bisect_right(ts, stamp)-1]
        counts[f"delivered_q{actual}"] += 1
        if category != "held":
            continue
        counts[f"held_q{actual}"] += 1
        due = (index+4)*STEP + DUE
        stop = min(due, following[index], HORIZON)
        reason = "horizon" if stop == HORIZON else "deadline" if stop == due else "replacement"
        counts["end_"+reason] += 1
        pieces = split(stamp, stop, ts, qs)
        correct, wrong = pieces[5], stop-stamp-pieces[5]
        require(pieces.total() == stop-stamp and min(correct, wrong) >= 0, "accounting")
        counts["held_ns"] += stop-stamp
        counts["correct_ns"] += correct
        counts["wrong_ns"] += wrong
        counts["all_correct" if not wrong else "all_wrong" if not correct else "mixed"] += 1
        if actual == 5:
            counts["later_wrong_ns"] += wrong
        else:
            counts["later_correct_ns"] += correct
        for phase, duration in pieces.items():
            counts[f"truth_q{phase}_ns"] += duration
        for state, duration in comparison(stamp, stop, baseline).items():
            counts[f"repeated_{state}_ns"] += duration


def export(c):
    require(c["edits"] == sum(c[k] for k in ("held", "expired", "same_packet", "older", "outside"))
            and c["edits"]-c["outside"] == sum(c[f"delivered_q{q}"] for q in range(6))
            and c["held"] == sum(c[f"held_q{q}"] for q in range(6))
            == c["all_correct"]+c["all_wrong"]+c["mixed"]
            == c["end_replacement"]+c["end_deadline"]+c["end_horizon"]
            and c["held_ns"] == c["correct_ns"]+c["wrong_ns"]
            == sum(c[f"truth_q{q}_ns"] for q in range(6))
            == sum(v for k, v in c.items() if k.startswith("repeated_")), "balance")
    return {k: format(Decimal(v), "f") if k.endswith("_ns") else v for k, v in c.items() if v}


def run_mode(mode, refs):
    version = "107" if mode in s.bench.CONDITIONS else "106"
    report = s.read(mode+"107_result")
    require(report["trace"] == s.sha(s.bench.HERE/(mode+version+"_trace.json")), "trace mismatch")
    totals = {tag: {clock: {g: Counter() for g in GRIDS} for clock in CLOCKS} for tag in refs}
    seen = set()
    streams = Counter()
    for i, (uid, _, _, raw, pins) in enumerate(s.checked(mode)):
        tag = "r05" if i < 36 else "r06"
        require(uid in refs[tag] and (tag, uid) not in seen, "stream")
        seen.add((tag, uid))
        log, times, _ = s.timed(raw)
        stamps = clocks(raw)
        require(stamps["total"] == times and "repeated" in pins and
                ("confirm" in pins) == (version == "107"), "clock or seal")
        answers, changed = decide(log, times, pins)
        if not changed:
            continue
        streams[tag] += 1
        validate_receiver(raw, answers, stamps)
        _, ts, qs, _ = refs[tag][uid]
        require(all(a < b for a, b in zip(ts, ts[1:])) and ts[0] < s.START, "labels")
        for clock in CLOCKS:
            for grid, lane in GRIDS.items():
                inspect(answers, changed, stamps[clock], ts, qs, lane, totals[tag][clock][grid])
    require(seen == {(tag, uid) for tag, labels in refs.items() for uid in labels}, "incomplete")
    prior = report["edits"]["confirm"]
    d = totals["r06"]["total"]["dense"]
    require(d["edits"] == prior["trace"] and d["delivered_q5"] == prior["trace_delivered_hit"]
            and d["edits"]-d["outside"]-d["delivered_q5"] == prior["trace_delivered_wrong"],
            "107 disagreement")
    for groups in totals.values():
        for grids in groups.values():
            sparse = sum((x for name, x in grids.items() if name != "dense"), Counter())
            for key in ("edits", "outside", *(f"delivered_q{q}" for q in range(6))):
                require(sparse[key] == grids["dense"][key], "partition")
        for g in GRIDS:
            early, late = (groups[clock][g] for clock in CLOCKS)
            require(all(early[k] == late[k] for k in early.keys() | late.keys()
                        if not k.endswith("_ns")), "clock-dependent counts")
            require(all(c["held_ns"] == c["repeated_unknown_ns"] for c in (early, late)),
                    "baseline was not exclusively uncertain")
    return dict(trace=report["trace"], streams_with_edits=dict(streams),
                **{tag: {clock: {g: export(c) for g, c in grids.items()}
                         for clock, grids in groups.items()} for tag, groups in totals.items()})


def run(root):
    require(STEP == s.STEP == 50_000_000 and s.r.HORIZON == HORIZON and DUE == s.r.DUE == 250_000_000,
            "schedule")
    refs = {tag: s.r.s.records(root, tag) for tag in ("r05", "r06")}
    with localcontext() as context:
        context.prec = 60
        return dict(retrospective=True, horizon_ns=HORIZON, due_ns=DUE,
                    modes={m: run_mode(m, refs) for m in MODES})


if __name__ == "__main__":
    folder, *flags = sys.argv[1:]
    result = run(Path(folder))
    s.stats.write("held108_result", result, flags)
    print("Verified the series 107 refinements on four schedules.")
