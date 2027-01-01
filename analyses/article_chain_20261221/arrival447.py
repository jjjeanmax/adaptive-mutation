"""Bounds on the timing of concurrent calls in the three pinned fixtures.

All checks are retrospective. No measured scheduling or phase inference.
Use the same unit-slope clocks and 1 microsecond inequality tolerance as 440.
The task lines have no common dispatcher. Never equate a client timestamp
minus an elapsed time with the exact start of a request.
"""
from bisect import bisect_left
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from capture445 import c, load, require, sequence
from return445 import sources
from side440 import ns, elapsed

TOLERANCE = 1000


def interval(prev, event, reply):
    """Call S and S+L, with clock-unit inequalities and explicit padding."""
    r, o = ns(event["received_s"]), ns(event["occurred_s"])
    l, d = elapsed(reply), elapsed(event)
    u = ns(reply["time_s"])
    require(prev < r < u and 0 <= o <= r and d >= 0 and l > 0)
    start_lo = max(prev, r-l-TOLERANCE)
    start_hi = min(u-l, o-d) + TOLERANCE
    end_lo = max(r, prev+l-TOLERANCE)
    end_hi = u
    handler_lo, handler_hi = start_lo, o-d+TOLERANCE
    if start_lo > start_hi or end_lo > end_hi or handler_lo > handler_hi:
        return None
    return dict(start=(start_lo, start_hi), end=(end_lo, end_hi),
                handler=(handler_lo, handler_hi), client=(prev, start_hi),
                wire=(start_lo, handler_hi), registration=(r, r),
                elapsed=l, return_at=u)


def before(one, two):
    """Return +1 for necessary order, -1 for excluded, zero for undecided."""
    if one[1]+TOLERANCE < two[0]:
        return 1
    if one[0] > two[1]+TOLERANCE:
        return -1
    return 0


def both(one, two):
    return min(one, two)


def either(one, two):
    return max(one, two)


def tests(a, b):
    # A and B here refer to server log order only.
    overlap = both(before(a["start"], b["end"]), before(b["start"], a["end"]))
    c_ready = before(b["client"], a["wire"])
    c_reverse = before(a["client"], b["wire"])
    # Wire emission is bounded by the instant of handler entry. Header
    # reception at the server must precede execution of the handler.
    # Min duration supported by latest possible starts, earliest
    # possible ends, and the two measured client durations themselves.
    minimum = min(a["elapsed"], b["elapsed"],
                  a["end"][0]-b["start"][1], b["end"][0]-a["start"][1])
    maximum = min(a["elapsed"], b["elapsed"],
                  a["end"][1]-b["start"][0], b["end"][1]-a["start"][0])
    def above(us):
        if minimum > us*1000 + TOLERANCE:
            return 1
        if maximum < us*1000 - TOLERANCE:
            return -1
        return 0
    return dict(overlap=overlap, overlap_50us=above(50), overlap_1ms=above(1000),
                both_ready_before_first_handler=both(before(a["client"], b["handler"]),
                                                     before(b["client"], a["handler"])),
                both_ready_before_first_logged_response=both(before(a["client"], b["registration"]),
                                                            before(b["client"], a["registration"])),
                after_timer_before_first_wire=both(before(a["start"], b["wire"]),
                                                   before(b["start"], a["wire"])),
                timer_order_separated=either(before(a["start"], b["start"]), before(b["start"], a["start"])),
                b_ready_before_a_wire=c_ready,
                a_ready_before_b_wire=c_reverse,
                both_ready_before_first_wire=both(c_ready, c_reverse),
                b_timer_before_a_timer=before(b["start"], a["start"]),
                b_timer_before_a_handler=before(b["start"], a["handler"]),
                a_timer_before_b_handler=before(a["start"], b["handler"]),
                b_handler_before_a_handler=before(b["handler"], a["handler"]),
                b_timer_before_a_log=before(b["start"], a["registration"]),
                b_handler_before_a_log=before(b["handler"], a["registration"]),
                b_wire_before_a_log=before(b["wire"], a["registration"]),
                b_wire_before_a_done=before(b["wire"], a["end"]),
                timers_before_first_handler=both(before(a["start"], b["handler"]),
                                                  before(b["start"], a["handler"])),
                both_ready_before_both_timers=both(before(a["client"], b["start"]),
                                                      before(b["client"], a["start"])))


def units(row):
    """Every candidate of 446B and all other admissions with one pending."""
    seq = sequence(row)
    events = c.ref.direct(row)
    refs = c.ref.compatibility(events, row["clients"])
    times = {actor: [] for actor in c.ref.ACTORS}
    replies = {}
    for r in row["clients"]:
        require(r["status"] != 0)
        t = r["time_s"]
        times[r["actor"]].append(t)
        replies[t] = r
    for series in times.values():
        require(series == sorted(series))
    end = row["observation_end_s"]
    options = {}
    counts = Counter()
    for i, e in events.items():
        who = refs[i][0]
        lanes = c.ref.ACTORS if who == "ambiguous" else (who,)
        cand = {}
        for lane in lanes:
            stamps = times[lane]
            j = bisect_left(stamps, e["received_s"])
            v = replies[stamps[j]]
            require(v["status"] == e["status"] != 0)
            p = ns(stamps[j-1]) if j else 0
            bounds = interval(p, e, v)
            if bounds:
                cand[lane] = bounds
        require(cand)
        options[i] = cand
        counts["calls"] += 1
        counts["observed"] += int(e["received_s"] < end)
    pending = 0
    block = []
    selected = []
    for k, (t, i, e) in enumerate(seq):
        if i is None:
            pending -= 1
            if not pending:
                block.clear()
        else:
            if pending == 0 and k+1 < len(seq) and seq[k+1][1] is not None:
                a, b = i, seq[k+1][1]
                eb = events[b]
                if eb["received_s"] >= end:
                    label = "tail"
                elif refs[a][0] == "ambiguous":
                    require(refs[b][0] == "ambiguous")
                    label = "disputed"
                else:
                    require(refs[a][0] != refs[b][0] and e["status"] != eb["status"])
                    label = "different"
                common = ["all", label]
                if label != "tail":
                    common.append("observed")
                if label == "disputed" and all(e[f] == eb[f] for f in ("target", "path", "method")):
                    common.append("same_route")
                matches = [(u, v) for x, u in options[a].items()
                           for y, v in options[b].items() if x != y]
                require(matches)
                # Remove one-sided choices when a different registration
                # of the same block cannot occupy the remaining return slot.
                if len(matches) == 1:
                    for idx, only in zip((a, b), matches[0], strict=True):
                        options[idx] = {lane: obj for lane, obj in options[idx].items()
                                        if obj is only}
                        require(len(options[idx]) == 1)
                selected.append((common, matches))
                counts[label] += 1
                counts["two_orders"] += int(len(matches) == 2 and label == "disputed")
            if pending == 1 and len(block) > 1:
                counts["extra_pending"] += 1
            block.append(i)
            pending += 1
        require(pending in (0, 1, 2))
    require(pending == 0)
    require(not counts["extra_pending"])
    return counts, selected, sweep(options, events, end)


def sweep(options, events, end):
    """Sweep both lines of return slots, including every possible overlap.

    Slot j on a line is within (previous return, this return]. For a
    pair of slots with nonempty intersection, that intersection includes
    the earlier of the two log times. This says nothing about network use.
    A given slot has one or two admissible HTTP registrations.
    """
    lines = defaultdict(lambda: defaultdict(list))
    for idx, choices in options.items():
        for lane, values in choices.items():
            lines[lane][values["return_at"]].append((idx, values))
    xs, ys = (sorted(slots.items()) for slots in (lines[k] for k in c.ref.ACTORS))
    require(len(xs)+len(ys) == len(options))
    require(len({t for t, _ in xs + ys}) == len(options))
    i = j = 0
    results = {"all": Counter(), "observed": Counter()}
    populations = []
    for slots in (xs, ys):
        population = 0
        for _, alternatives in slots:
            flags = {events[idx]["received_s"] < end for idx, _ in alternatives}
            require(len(flags) == 1)
            population += int(True in flags)
        populations.append(population)
    results["all"]["cross_pairs"] = len(xs)*len(ys)
    results["observed"]["cross_pairs"] = populations[0]*populations[1]
    while i < len(xs) and j < len(ys):
        u, left = xs[i]
        v, right = ys[j]
        require(u != v)
        require(all(max(a["client"][0], b["client"][0]) < min(u, v)
                    for _, a in left for _, b in right))
        i += u < v
        j += v < u
        valid = [(x, y, a, b) for x, a in left for y, b in right if x != y]
        require(valid)
        for key in ("all", "observed"):
            if key == "observed":
                included = {max(events[x]["received_s"], events[y]["received_s"]) < end
                            for x, y, _, _ in valid}
                require(len(included) == 1)
                if included == {False}:
                    continue
            tally = results[key]
            tally["candidate"] += 1
            known = {ns(max(events[x]["received_s"], events[y]["received_s"])) < min(u,v)
                     for x,y,_,_ in valid}
            require(len(known) == 1)
            part = "closed" if True in known else "outside"
            tally[part] += 1
            labels = []
            for _, _, a, b in valid:
                labels.append((both(before(a["start"], b["end"]), before(b["start"], a["end"])),
                               both(before(a["client"], b["wire"]), before(b["client"], a["wire"]))))
            for k, label in enumerate(("overlap", "both_ready")):
                outcomes = [p[k] for p in labels]
                flag = ("must" if min(outcomes) == 1 else
                        "excluded" if max(outcomes) == -1 else "undecided")
                tally[label+"_"+flag] += 1
                tally[part+"_"+label+"_"+flag] += 1
    for summary in results.values():
        summary["disjoint_slots"] = summary["cross_pairs"] - summary["candidate"]
        require(summary["disjoint_slots"] >= 0)
    return results


def audit():
    out = defaultdict(Counter)
    counts = defaultdict(Counter)
    sweeps = defaultdict(Counter)
    for name, _, row, _ in c.inputs(False):
        require(row["clock"] == "common_monotonic_in_one_process")
        n, pairs, extra = units(row)
        for cut, summary in extra.items():
            sweeps[cut].update(summary)
            if cut == "observed":
                sweeps[name].update(summary)
        for key in ("total", name):
            counts[key].update(n)
            counts[key]["records"] += 1
        for tags, matches in pairs:
            values = [tests(a, b) for a, b in matches]
            flags = Counter(n=1)
            for test in values[0]:
                choices = [result[test] for result in values]
                flags[test+"_must"] = int(min(choices) > 0)
                flags[test+"_excluded"] = int(max(choices) < 0)
                flags[test+"_undecided"] = int(min(choices) <= 0 <= max(choices))
            for tag in tags:
                out[tag].update(flags)
                if tag in ("disputed", "different", "observed"):
                    out[name+"_"+tag].update(flags)
    return dict(counts=counts, times=out, sweeps=sweeps, tolerance_ns=TOLERANCE)


def check(report):
    checks = load("results446b.json")["counts"]
    summary = report["counts"]["total"]
    require(summary["records"] == 276 and summary["calls"] == 204889)
    require(summary["observed"] == 204786 and summary["two_orders"] == 1037)
    for key in ("different", "disputed", "tail"):
        require(summary[key] == checks[key])
    for key, counts in report["times"].items():
        for metric in counts:
            if metric.endswith("_must"):
                require(sum(counts[metric[:-5]+"_"+l] for l in
                            ("must", "excluded", "undecided")) == counts["n"])
    for cut in ("all", "observed", "r04", "r05", "r06"):
        tally = report["sweeps"][cut]
        require(tally["disjoint_slots"] + tally["candidate"] == tally["cross_pairs"])
        table = report["times"][cut if cut in ("all", "observed") else cut+"_observed"]
        require(tally["closed"] == table["n"])
        require(tally["candidate"] == tally["outside"]+tally["closed"])
        for k, label in (("overlap", "overlap"), ("both_ready", "both_ready_before_first_wire")):
            total = 0
            for suffix in ("must", "excluded", "undecided"):
                total += tally[k+"_"+suffix]
                require(tally["closed_"+k+"_"+suffix] == table[label+"_"+suffix])
                require(tally[k+"_"+suffix] ==
                        tally["closed_"+k+"_"+suffix]+tally["outside_"+k+"_"+suffix])
            require(total == tally["candidate"])


def main():
    global TOLERANCE
    require(sys.argv[1:] in (["--collect"], ["--verify"]))
    code = sources()
    require(code == load("return445.json")["sources"])
    report = audit()
    check(report)
    TOLERANCE = 0
    exact = audit()
    check(exact)
    report["source"] = code
    report["no_slack"] = {name: exact["sweeps"][name] for name in ("all", "observed")}
    require(report["times"]["observed"] == exact["times"]["observed"])
    if sys.argv[1:] == ["--collect"]:
        with (HERE/"arrival447.json").open("x", encoding="utf-8", newline="\n") as f:
            json.dump(report, f, sort_keys=True, indent=1)
            f.write("\n")
    require(load("arrival447.json") == report)
    print(report["counts"]["total"])
    print(report["sweeps"]["observed"])


if __name__ == "__main__":
    main()
