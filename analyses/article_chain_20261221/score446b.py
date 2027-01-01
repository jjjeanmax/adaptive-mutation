"""Evaluate already fixed two-line proposals on the archived and local clocks."""
from bisect import bisect_right
from collections import Counter, defaultdict
from statistics import median
import json
import zlib

from capture445 import c, require, sequence, seal_digest, load
from phase_coissue446 import METHODS, MODES
from score445 import permutations, score_group
from score440 import render, LEN


def observe(bucket, item):
    for k, v in item.items():
        bucket[k] += int(v)


def recalc(row, seq, positions, pairs, out):
    # At server registration the early pair flag is counterfactual. The
    # later flag uses only previously observed headers for the first job.
    maps = {i: [tuple(t[0] for t in values)]*3 for i, values in positions}
    for i, j, tables, _, _ in pairs:
        for idx, table in zip((i,j), tables, strict=True):
            require(maps[idx][0] == tuple(t[0] for t in table))
            maps[idx][1] = tuple(t[2] for t in table)
            if idx == j:
                maps[idx][2] = maps[idx][1]
    predictions = list(maps.values())
    edges, audit = permutations(row, seq)
    for k, method in enumerate(("backoff", "batch", "second")):
        values = score_group(row, seq, predictions, edges, k)
        for group in out:
            pair = group.setdefault(method, [[0]*LEN, [0]*LEN])
            for i in (0,1):
                pair[i] = list(map(int.__add__, pair[i], values[i]))
    return audit["pairs"]


def policy_stats(runs, who, m, line, q):
    sent, begin, used, read, end = runs[who][line][1:]
    ctrl = runs["off"][line]
    margin = min(read-used, ctrl[4]-used, ctrl[4]-ctrl[1]-(used-sent), 250000000-used)
    value = runs[who][line][0]
    own, other = value[line][m], value[1-line][m]
    hit = own == (1 << q) and not other
    excluded = not (own & (1 << q))
    return dict(n=1, unique=(own > 0 and not other), wrong=not own,
                h=hit, e=excluded, local=(hit and used < read and used < 250000000),
                strict=hit and margin > 0, reserve=hit and margin > 50000)


def timing(runs, mode, cost, times):
    x, y = runs[mode]
    t = times[mode]
    t["batch"].append(min(x[4],y[4]))
    t["submitted"].append(int(max(x[1],y[1]) < min(x[5],y[5])))
    t["overlap"].append(int(max(x[2],y[2]) < min(x[5],y[5])))
    if mode == "off":
        t["prepare"].append(cost)
        return
    for lane, data in enumerate((x,y)):
        _, sent, start, used, read, end = data
        ctrl = runs["off"][lane]
        t["lead"].append(read-used)
        t["decision"].append(used)
        t["delta"].append(read-ctrl[4])
        t["lead_off"].append(ctrl[4]-used)
        t["lead_sent"].append(ctrl[4]-ctrl[1]-(used-sent))
        t["before"].append(int(used < read and used < 250000000))
        t["equal"].append(int(used == read))


def compare(groups, times, variants, phases, tables, same, cost):
    require(sorted((r,f) for r,f,*_ in variants) == [(0,0),(0,1),(1,0),(1,1)])
    extrema = defaultdict(list)
    for rev, first, lost, runs in variants:
        if rev not in phases:
            continue
        truth = phases[rev]
        for mode in ("off", *MODES):
            timing(runs, mode, cost, times)
            if mode == "off":
                continue
            for lane, (reply,*_) in enumerate(runs[mode]):
                expect = mode == "kind" and same[0] or mode == "route" and same[1] or (
                    mode == "missing" and lane == lost)
                original = tables[rev ^ lane]
                require(reply[lane] == original[lane])
                require(reply[1-lane] == (original[1-lane] if expect else [0]*3))
            for m, method in enumerate(METHODS):
                keys = [g[mode][method] for g in groups]
                rows = [policy_stats(runs, mode, m, j, q) for j,q in enumerate(truth)]
                for lane, stats in enumerate(rows):
                    tags = ["all", "q"+str(truth[lane]), "first_sent" if lane == first else "last_sent"]
                    if same[1]:
                        tags.append("same_route")
                        if truth[1]:
                            tags.append("same_distinct")
                    if same[0]:
                        tags.append("same_kind")
                    for g in keys:
                        for tag in tags:
                            observe(g[tag], stats)
                pair = dict(n=1, h=all(v["h"] for v in rows),
                            strict=all(v["strict"] for v in rows),
                            reserve=all(v["reserve"] for v in rows),
                            e=any(v["e"] for v in rows))
                for g in keys:
                    observe(g["pairs"], pair)
                    if same[1] and truth[1]:
                        observe(g["pairs_same_distinct"], pair)
                p = dict(h=sum(r["h"] for r in rows), e=sum(r["e"] for r in rows),
                         strict=sum(r["strict"] for r in rows), pair_h=pair["h"],
                         pair_e=pair["e"], pair_strict=pair["strict"])
                extrema[mode,method].append(p)
    for (mode, method), vals in extrema.items():
        # Worst order and assignment per pair, separate extrema per metric.
        bounds = {k: (max if k.endswith("e") else min)(int(v[k]) for v in vals)
                  for k in vals[0]}
        for g in groups:
            observe(g[mode][method]["worst"], dict(n=2, **bounds))


def summarize(m):
    if not m:
        return {}
    return {k: dict(n=len(v), yes=sum(v)) if k in ("submitted","overlap","before","equal")
            else dict(n=len(v), median=median(v), lo=min(v), hi=max(v),
                      p95=sorted(v)[(95*len(v)-1)//100]) for k,v in m.items()}


def score(blocks, pins, smoke):
    def make():
        return defaultdict(lambda: defaultdict(lambda: defaultdict(lambda: defaultdict(Counter))))
    disputed, distinct = make(), make()
    totals = defaultdict(dict)
    timings = {name:defaultdict(lambda:defaultdict(list)) for name in ("disputed","different")}
    counts = Counter()
    source = c.inputs(False)
    for packed,pin in zip(blocks,pins,strict=True):
        src, _, row, rec = next(source)
        bundle = json.loads(zlib.decompress(packed))
        require(seal_digest(bundle) == pin and bundle[:2] == [src,rec["id"]])
        seq, stamps = sequence(row), [x["time_s"] for x in row["truth"]]
        positions, pairs = bundle[2:]
        expected = recalc(row, seq, positions, pairs, (totals["total"], totals[src]))
        events = c.ref.direct(row)
        links = c.ref.compatibility(events, row["clients"])
        number = 0
        for i,j,tables,cost,variants in pairs:
            a,b = events[i],events[j]
            if b["received_s"] >= row["observation_end_s"]:
                counts["tail"] += 1
                continue
            same = (c.operation(a)==c.operation(b), all(a[k]==b[k] for k in ("method","path","target")))
            states = [row["truth"][bisect_right(stamps,r["received_s"])-1]["state"] for r in (a,b)]
            if links[i][0] == "ambiguous":
                require(links[j][0] == "ambiguous" and states[0] == states[1])
                number += 1
                phases = {v:(0,states[0]) for v in (0,1)}
                counts["disputed"] += 1
                counts["same_kind"] += same[0]
                counts["same_route"] += same[1]
                counts["same_distinct"] += bool(same[1] and states[0] != 0)
                bucket, clock = disputed, "disputed"
            else:
                require(links[j][0] in c.ref.ACTORS and links[i][0] != links[j][0])
                if a["status"] == b["status"]:
                    counts["other_known"] += 1
                    continue
                rev = c.ref.ACTORS.index(links[i][0])
                phases = {rev:(0,states[1-rev])}
                counts["different"] += 1
                bucket, clock = distinct, "different"
            compare((bucket[src],bucket["total"]), timings[clock], variants, phases, tables, same, cost)
        require(number == expected)
    archive = {s:{m:render(pair) for m,pair in g.items()} for s,g in totals.items()}
    if not smoke:
        require(next(source,None) is None)
        require((counts["disputed"],counts["same_kind"],counts["same_route"]) == (1160,193,168))
        prior = load("results445.json")["groups"]
        for src, table in archive.items():
            require(table["backoff"] == prior[src]["backoff"])
            for name in ("backoff","invariant"):
                rule = "batch" if name == "invariant" else name
                actual = disputed[src]["handle"][name]["worst"]
                row = table[rule]["unresolved"]
                require([actual["h"],actual["e"]] == [row["bound"][0],row["miss_bound"][1]])
    return dict(counts=counts, disputed=disputed, different=distinct, archive=archive,
                timings={key:{m:summarize(data) for m,data in t.items()} for key,t in timings.items()})
