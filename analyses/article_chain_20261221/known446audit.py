"""Independent check of known446 by paired histories, including time sensitivity.

Rebuild each selected line as a queue of its last three registrations. Each
line is serial, so they have all returned before that line's next registration.
This second implementation does not traverse the predictor's transition graph.
It agrees with the frozen-graph result and checks both marks of each answer
against the original projected set. Only aggregate values leave memory.
"""
from pathlib import Path
from bisect import bisect_right
from collections import Counter
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from known446 import (c, sequence, require, notice, load, save, seal_digest, capture,
                      COLUMNS)
from capture445 import training, Context
from side440 import ns, elapsed

LAGS = ("lag1", "lag2", "lag3")
PHASES = tuple("q"+str(k) for k in range(6))
FIRST = tuple("first_"+k for k in PHASES)
GROUPS = ("all", "routine", "unresolved", *PHASES, *FIRST, "same_op", "same_route",
          "mixed_states", "same_op_mixed", "same_route_mixed",
          "gap", "gap_routine", *("gap_"+q for q in PHASES), *LAGS,
          "gap_multiple", "gap_after_same_op", "gap_after_other_op",
          "gap_after_equal_history", "gap_after_distinct_history", "other")
METRICS = ("h", "e", "new_h", "new_e", "prior_h", "prior_e",
           "fallback", "fallback_new_e", "fallback_new_h",
           "changed", "wrong_single", "available", "reference_h", "reference_e",
           "forecast_h", "forecast_e", "direct_new_e", "fallback_new_e_reference_all",
           "new_e_to_q0", "new_e_from_q0", "new_e_between_active",
           "pair_both_h", "pair_one_or_more_e", "pair_prior_both_h",
           "pair_prior_one_or_more_e")
SIZE = len(METRICS)
OFF = {key: i*SIZE for i, key in enumerate(GROUPS)}
LEN = len(GROUPS)*SIZE


class Tables(Context):
    keys = None

    def freeze(self, reference):
        Tables.keys = frozenset(self.counts)
        return super().freeze(reference)


def partitions(seq, mapping, end, merged):
    """Build one step per known registration or closed disputed pair."""
    result = []
    prev = [0, 0]
    pair = False
    for pos, (t, idx, e) in enumerate(seq):
        if t >= end:
            break
        if idx is None:
            prev[c.ref.ACTORS.index(e["actor"])] = ns(e["time_s"])
            continue
        if pair:
            pair = False
            continue
        who = mapping[idx][0]
        if who in c.ref.ACTORS:
            result.append((((t, e, merged[pos][0]),), (c.ref.ACTORS.index(who),), (True,)))
            continue
        pair = True
        t2, idx2, e2 = seq[pos+1]
        require(idx2 is not None and mapping[idx2][0] not in c.ref.ACTORS and t2 < end)
        returns = {c.ref.ACTORS.index(r["actor"]): r for _, k, r in seq[pos+2:pos+4]
                   if k is None}
        require(len(returns) == 2 and len({e["status"], e2["status"],
                                         *(r["status"] for r in returns.values())}) == 1)
        accepted = []
        for lane in (0, 1):
            ok = True
            for line, req in ((lane, e), (1-lane, e2)):
                start = ns(req["occurred_s"]) - elapsed(req)
                ok &= (prev[line] <= start+1000 and
                       ns(req["received_s"]) - start <= elapsed(returns[line])+1000)
            accepted.append(ok)
        require(any(accepted))
        step = ((t, e, merged[pos][0]), (t2, e2, merged[pos+1][0]))
        result.append((step, (0, 1), tuple(accepted)))
    require(not pair)
    return result


def error(mask, truth):
    return int(mask == truth), int(mask & truth == 0)


def add(vec, tags, delta):
    y = vec.copy()
    for tag in tags:
        base = OFF[tag]
        for j, value in enumerate(delta, base):
            y[j] += value
    return y


def insert(states, key, lo, hi):
    other = states.get(key)
    if other is None:
        states[key] = lo, hi
    else:
        states[key] = list(map(min, other[0], lo)), list(map(max, other[1], hi))


def run(row, frames, model, answer):
    times = [s["time_s"] for s in row["truth"]]
    end = row["observation_end_s"]
    refs = c.ref.compatibility(c.ref.direct(row), row["clients"])
    seq = sequence(row)
    blocks = partitions(seq, refs, end, frames)
    marks = [(), ()]
    n = Counter(FIRST[s["state"]] for s in row["truth"][1:] if s["time_s"] < end)
    # Each entry carries lower and upper sums, once with all paths and
    # once with timing-compatible paths only.
    zero = [0]*LEN
    states = {((), (), -1): (zero, zero)}
    timed = states
    audit = Counter()
    for batch, choices, flags in blocks:
        disputed = len(batch) == 2
        data = []
        for t, e, prior in batch:
            z = bisect_right(times, t)-1
            q = row["truth"][z]["state"]
            data.append((c.operation(e), notice(row, e), z, q, t < times[z]+.25, prior))
        common = ["all"]
        if disputed:
            require(data[0][2] == data[1][2])
            audit["pairs"] += 1
            audit["both_timed"] += int(all(flags))
            common.append("unresolved")
            same = data[0][0] == data[1][0]
            mixed = data[0][3] != 0
            if mixed:
                common.append("mixed_states")
            if same:
                common.append("same_op")
                if mixed:
                    common.append("same_op_mixed")
            if all(batch[0][1][k] == batch[1][1][k] for k in ("method", "path", "target")):
                common.append("same_route")
                if mixed:
                    common.append("same_route_mixed")
            n.update(common)
            n.update(common)
            n.update(("routine", "q0", PHASES[data[0][3]]))
            for lane in (0, 1):
                marks[lane] = (same,) + marks[lane][:2]
        else:
            lane, = choices
            history = marks[lane]
            missing = [k for k, kind in enumerate(history) if kind is not None]
            phase = data[0][3] if lane else 0
            if missing:
                m = missing[0]
                common.extend(("gap", LAGS[m], "gap_"+PHASES[phase],
                               "gap_after_same_op" if history[m] else "gap_after_other_op",
                               "gap_after_equal_history" if all(history[k] for k in missing)
                               else "gap_after_distinct_history"))
                if not lane:
                    common.append("gap_routine")
                if len(missing) > 1:
                    common.append("gap_multiple")
            else:
                common.append("other")
            n.update(common)
            n.update((PHASES[phase],) if lane else ("routine", "q0"))
            marks[lane] = (None,) + history[:2]
        dest, short, possible, limited = {}, {}, set(), set()
        for key, (lo, hi) in states.items():
            for initial, allowed in zip(choices, flags, strict=True):
                previous = list(key)
                path = allowed and key in timed
                pair_h, pair_e, pair_ph, pair_pe = True, False, True, False
                if path:
                    a, b = timed[key]
                l, h = lo, hi
                for j, (op, mark, z, q, early, prior) in enumerate(data):
                    lane = initial ^ j
                    phase = q if lane else 0
                    truth = 1 << phase
                    hist = previous[lane]
                    v = answer(hist, op)
                    masks = [v[k] for k in COLUMNS]
                    for current, both in zip(masks, prior, strict=True):
                        require(0 < current <= 63 and (current & both[lane]) == current)
                    audit["checked_branches"] += 1
                    bare = tuple(x for (x, _), _ in hist)
                    retired = bool(hist) and hist[-1][0][1]
                    fallback = ((bare, op) not in Tables.keys and not (
                        retired and model.eligible(tuple((p, None) for p in bare))))
                    ref, forecast, picked = masks
                    require(picked == (forecast if fallback else ref))
                    prior_mask = prior[2][lane]
                    hit, err = error(picked, truth)
                    ph, pe = error(prior_mask, truth)
                    dh, de = hit-ph, err-pe
                    require(dh >= 0 and de >= 0)
                    pair_h &= bool(hit)
                    pair_e |= bool(err)
                    pair_ph &= bool(ph)
                    pair_pe |= bool(pe)
                    if "gap" in common:
                        require(picked.bit_count() == 1)
                    # The four pair counts live only on the second member.
                    # Read only "unresolved", "same_op", "same_route" and
                    # their mixed-state subsets for pair-level comparisons.
                    d = (hit, err, dh, de, ph, pe, int(fallback), int(fallback and de),
                         int(fallback and dh), int(picked != prior_mask),
                         int(err and picked.bit_count() == 1), 1,
                         *error(ref, truth), *error(forecast, truth),
                         int(not fallback and de), int(fallback and de and ref == 63),
                         int(de and picked == 1), int(de and phase == 0),
                         int(de and phase != 0 and picked != 1),
                         int(j and pair_h), int(j and pair_e),
                         int(j and pair_ph), int(j and pair_pe))
                    tags = [*common, PHASES[phase]]
                    if lane == 0:
                        tags.append("routine")
                    elif z > 0 and z != previous[2] and early:
                        tags.append(FIRST[phase])
                    if "gap" in common:
                        possible.add((hit, err, de, picked))
                        if path:
                            limited.add((hit, err, de, picked))
                    l, h = add(l, tags, d), add(h, tags, d)
                    if path:
                        a, b = add(a, tags, d), add(b, tags, d)
                    previous[lane] = hist[-2:] + (((op, mark), None),)
                    if lane:
                        previous[2] = z
                after = tuple(previous)
                insert(dest, after, l, h)
                if path:
                    insert(short, after, a, b)
        states, timed = dest, short
        require(states and timed and timed.keys() <= states.keys())
        if "gap" in common:
            for name, options in (("order", possible), ("timed", limited)):
                for tag in ("gap", LAGS[m], "gap_"+PHASES[phase]):
                    prefix = name+"_"+tag+"_"
                    audit[prefix+"may_E"] += int(any(v[1] for v in options))
                    audit[prefix+"must_E"] += int(all(v[1] for v in options))
                    audit[prefix+"must_new_E"] += int(all(v[2] for v in options))
                    audit[prefix+"must_H"] += int(all(v[0] for v in options))
                    audit[prefix+"may_E_or_H"] += int(any(v[0] for v in options)
                                                     and any(v[1] for v in options))
                    audit[prefix+"same_mask"] += int(len({v[3] for v in options}) == 1)
    out = {}
    for name, final in (("order", states), ("timed", timed)):
        root = {}
        for lo, hi in final.values():
            insert(root, None, lo, hi)
        out[name] = root[None]
    return n, out, audit


def render(acc):
    n, table, audit = acc
    data = {"audit": dict(audit)}
    for condition, (lo, hi) in table.items():
        out = {}
        for tag in GROUPS:
            out[tag] = dict(n=n[tag], **{metric: [lo[i], hi[i]]
                                          for i, metric in enumerate(METRICS, OFF[tag])})
        data[condition] = out
    return data


def verify(doc):
    primary = load("known446.json")["groups"]
    for src, groups in primary.items():
        order, timed = doc[src]["order"], doc[src]["timed"]
        for key in GROUPS:
            r = order[key]
            for table in (order, timed):
                if key == "gap":
                    require(table[key]["h"][0] + table[key]["e"][1] == r["n"])
                if key in ("unresolved", "same_op", "same_route", "mixed_states",
                           "same_op_mixed", "same_route_mixed"):
                    for field in ("pair_both_h", "pair_one_or_more_e", "pair_prior_both_h",
                                  "pair_prior_one_or_more_e"):
                        require(2*table[key][field][1] <= r["n"])
            if key in groups:
                base = groups[key]
                require(base["n"] == r["n"] and base["available"] == r["available"])
                for label in ("h", "e"):
                    for arm, prefix in (("backoff", ""), ("reference", "reference_"),
                                        ("forecast", "forecast_"), ("gain_over_445", "new_"),
                                        ("prior_backoff", "prior_")):
                        require(base[arm][label] == r[prefix+label])
            for label in METRICS:
                v = timed[key][label]
                require(0 <= r[label][0] <= v[0] <= v[1] <= r[label][1] <= r["n"])
        require(sum(order[k]["n"] for k in LAGS) == order["gap"]["n"])
        require(order["other"]["n"] + order["gap"]["n"] + order["unresolved"]["n"]
                == order["all"]["n"])
    audit = doc["total"]["audit"]
    require((audit["pairs"], audit["both_timed"]) == (1160, 1037))
    require(doc["total"]["order"]["mixed_states"]["n"] == 2*1132)


def main():
    require(sys.argv[1:] in (["--score"], ["--verify"], ["--smoke"]))
    smoke = sys.argv[1] == "--smoke"
    blocks, pins, seal = capture(smoke)
    if not smoke:
        require(seal == load("known446seal.json"))
    (model, answer), _ = training(Tables)
    source = c.inputs(False)
    acc = {}
    for block, pin in zip(blocks, pins, strict=True):
        src, _, row, rec = next(source)
        bundle = json.loads(zlib.decompress(block))
        require(seal_digest(bundle) == pin and bundle[:2] == [src, rec["id"]])
        n, out, audit = run(row, bundle[2], model, answer)
        for tag in ("total", src):
            counts, results, stats = acc.setdefault(tag, (Counter(), {}, Counter()))
            counts.update(n)
            stats.update(audit)
            for condition, edges in out.items():
                target = results.setdefault(condition, [[0]*LEN, [0]*LEN])
                for i in (0, 1):
                    target[i] = list(map(int.__add__, target[i], edges[i]))
    doc = {s: render(groups) for s, groups in acc.items()}
    if not smoke:
        require(next(source, None) is None)
        verify(doc)
        if sys.argv[1] == "--score":
            save("known446audit.json", doc)
        require(load("known446audit.json") == doc)
    for name in ("order", "timed"):
        print(name, doc["total"][name]["gap"])


if __name__ == "__main__":
    main()
