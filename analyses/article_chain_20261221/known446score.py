"""Evaluate the frozen branch estimates of known446 on every admissible path.

The oracle sees full logs only to restrict matching, label transitions and
extract retrospective subsets. This code cannot alter the frozen predictions.
"""
from bisect import bisect_right
from collections import Counter
import json
import zlib

from capture445 import c, sequence, require, load, seal_digest
from score445 import permutations
import q2445

PHASES = tuple("q"+str(i) for i in range(6))
FIRST = tuple("first_"+q for q in PHASES)
TAGS = ("all", "routine", "unresolved", *PHASES, *FIRST, "pair_routine",
        "pair_scenario", "same_op", "same_route", "gap", "gap_routine",
        *("gap_"+q for q in PHASES), "gap_in2", "old_errors_q2")
# Every pair of integers is (H, E). Deltas are inside the same path.
ARMS = ("reference", "forecast", "backoff")
COMPARE = ("gain_over_445", "gain_over_reference", "gain_over_forecast")
NAMES = (*ARMS, *("prior_"+a for a in ARMS), *COMPARE, "leak_routine", "availability")
WIDTH = 2*len(NAMES)
START = {key: i*WIDTH for i, key in enumerate(TAGS)}
LENGTH = len(TAGS)*WIDTH


def gaps(row, rec, training):
    """Same 6,227 known positions and same former exclusions as 445."""
    result = {}
    for j, role in enumerate(c.ref.ACTORS):
        times = sorted(x["time_s"] for x in row["clients"] if x["actor"] == role)
        h, prev, last = (), 0, None
        for r in rec["rows"]:
            if r[5] != role:
                continue
            t, phase, op = r[7], r[6], c.a.operation(r)
            count = bisect_right(times, t)
            require(count >= prev)
            h = (h + (None,)*(count-prev))[-3:]
            if None in h:
                tags = ["gap", "gap_"+PHASES[phase]]
                if not j:
                    tags.append("gap_routine")
                if phase == 2:
                    if last == 1:
                        tags.append("gap_in2")
                    old = q2445.masks(training.get((h, op), Counter()))[2]
                    if not old & (1 << phase):
                        tags.append("old_errors_q2")
                result[t] = j, phase, tags
            h = h[-2:] + ((op, None),)
            prev, last = count+1, phase
    return result


def same_kinds(seq, choices, end):
    """The two registrations in each ambiguous pair are consecutive."""
    pending = None
    tags = {}
    for t, i, e in seq:
        if t >= end or i is None or len(choices[i]) == 1:
            continue
        if pending is None:
            pending = (i, e)
            continue
        k, other = pending
        pair = ["unresolved"]
        if c.operation(e) == c.operation(other):
            pair.append("same_op")
        if all(e[f] == other[f] for f in ("target", "path", "method")):
            pair.append("same_route")
        tags[i] = tags[k] = pair
        pending = None
    require(pending is None)
    return tags


def measurements(current, prior, lane, phase):
    """The final control cheats via routine identity, for evaluation only."""
    truth = 1 << phase
    values = []
    for a, pair in zip(current, prior, strict=True):
        require(a and a | pair[lane] == pair[lane])
        values.extend((int(a == truth), int(not a & truth)))
    for pair in prior:
        a = pair[lane]
        values.extend((int(a == truth), int(not a & truth)))
    for first in (10, 0, 2):
        values.extend((values[4]-values[first], values[5]-values[first+1]))
    values.extend(values[4:6] if lane else (1, 0))
    values.extend((1, 0))
    require(len(values) == WIDTH)
    return values


def extend(vec, tags, delta):
    y = vec.copy()
    for tag in tags:
        base = START[tag]
        for j, value in enumerate(delta, base):
            y[j] += value
    return y


def merge(states, key, lo, hi, paths):
    if key in states:
        other_lo, other_hi, count = states[key]
        lo = list(map(min, lo, other_lo))
        hi = list(map(max, hi, other_hi))
        paths += count
    states[key] = lo, hi, paths


def solve(row, rec, frames, training):
    """Min and max separately for each additive functional.

    The state combines a frozen predictor branch, the last interval of
    the scenario line, and the matching state within an ambiguous pair.
    """
    seq, end = sequence(row), row["observation_end_s"]
    choices, audit = permutations(row, seq)
    stamps = [s["time_s"] for s in row["truth"]]
    breaks = gaps(row, rec, training)
    pairs = same_kinds(seq, choices, end)
    require(audit["changed"] == 0 and len(pairs) == 2*audit["pairs"])
    # Phase sizes are invariant since no disputed pair crosses a transition.
    n = Counter(FIRST[s["state"]] for s in row["truth"][1:] if s["time_s"] < end)
    zero = [0]*LENGTH
    states = {(0, -1, 0): (zero, zero, 1)}
    for (t, idx, _), (prior, edges) in zip(seq, frames, strict=True):
        if t >= end:
            break
        outgoing = {}
        for edge in edges:
            outgoing.setdefault(edge[0], []).append(edge[1:])
        dst = {}
        if idx is None:
            for (source, last, match), (lo, hi, count) in states.items():
                for _, target in outgoing.get(source, ()):
                    merge(dst, (target, last, match), lo, hi, count)
        else:
            z = bisect_right(stamps, t)-1
            require(z >= 0)
            routes = {(src, j): target for src, j, target in choices[idx]}
            counted = False
            for (source, last, match), (lo, hi, count) in states.items():
                for lane, target, predictions in outgoing.get(source, ()):
                    if (match, lane) not in routes:
                        continue
                    q = row["truth"][z]["state"] if lane else 0
                    tags = ["all", PHASES[q]]
                    if not lane:
                        tags.append("routine")
                    if idx in pairs:
                        tags.extend(pairs[idx])
                        tags.append("pair_scenario" if lane else "pair_routine")
                    if t in breaks:
                        a, b, extra = breaks[t]
                        require((a, b) == (lane, q) and idx not in pairs)
                        tags.extend(extra)
                    # Counts on ambiguous pairs are handled once below.
                    if not counted and idx not in pairs:
                        n.update(tags)
                        counted = True
                    if lane and z > 0 and z != last and t < stamps[z]+.25:
                        tags.append(FIRST[q])
                    v = measurements(predictions, prior, lane, q)
                    left = extend(lo, tags, v)
                    right = left if lo is hi else extend(hi, tags, v)
                    state = target, z if lane else last, routes[match, lane]
                    merge(dst, state, left, right, count)
            if idx in pairs:
                n["all"] += 1
                n.update(pairs[idx])
                if choices[idx][0][1] == 0:
                    n.update(("routine", "q0", PHASES[row["truth"][z]["state"]],
                              "pair_routine", "pair_scenario"))
        require(dst)
        states = dst
    result = {}
    for (_, _, match), (lo, hi, count) in states.items():
        require(match == 0)
        merge(result, 0, lo, hi, count)
    lo, hi, count = result[0]
    require(count == 1 << audit["pairs"])
    require(n["all"] == len(c.calls(row)) and n["gap"] == len(breaks))
    return n, lo, hi


def render(acc):
    n, lo, hi = acc
    result = {}
    for key in TAGS:
        group = {"n": n[key]}
        for k, method in enumerate(NAMES):
            base = START[key]+2*k
            if method == "availability":
                group["available"] = [lo[base], hi[base]]
                continue
            group[method] = {"h": [lo[base], hi[base]], "e": [lo[base+1], hi[base+1]]}
        result[key] = group
    return result


def compare(groups):
    old, oracle = load("results445.json"), load("results442c.json")
    for src, rows in groups.items():
        for key, r in rows.items():
            n = r["n"]
            for method in ARMS:
                for k, field in (("h", "bound"), ("e", "miss_bound")):
                    now, then = r[method][k], r["prior_"+method][k]
                    require(0 <= then[0] <= then[1] <= n and 0 <= now[0] <= now[1] <= n)
                    require(now[0] >= then[0] and now[1] >= then[1])
                    if key in old["groups"][src][method]:
                        base = old["groups"][src][method][key]
                        require(base["n"] == [n, n] and base["available"] == r["available"])
                        require(base[field] == then)
                        if method == "reference":
                            require(now == oracle[src]["combined"][key][field])
                    if key in old["gaps"][src]:
                        gap = old["gaps"][src][key]
                        count = gap[method+"_"+k]
                        require(gap["n"] == n and then == [count, count])
            # Selecting a subset can only increase H and E on each path.
            for k in ("h", "e"):
                require(r["gain_over_445"][k][0] >= 0)
    totals = groups["total"]
    require([totals[tag]["n"] for tag in
             ("all", "unresolved", "same_op", "same_route", "gap", "old_errors_q2")] ==
            [204786, 2320, 386, 336, 6227, 15])


def score(blocks, pins, smoke):
    training = q2445.fit()[0]
    source = c.inputs(False)
    acc = {}
    for block, pin in zip(blocks, pins, strict=True):
        name, _, row, rec = next(source)
        bundle = json.loads(zlib.decompress(block))
        require(seal_digest(bundle) == pin and bundle[:2] == [name, rec["id"]])
        n, lo, hi = solve(row, rec, bundle[2], training)
        for src in (name, "total"):
            total = acc.setdefault(src, [Counter(), [0]*LENGTH, [0]*LENGTH])
            total[0].update(n)
            total[1] = list(map(int.__add__, total[1], lo))
            total[2] = list(map(int.__add__, total[2], hi))
    groups = {src: render(a) for src, a in acc.items()}
    if not smoke:
        require(next(source, None) is None)
        compare(groups)
    return dict(groups=groups)
