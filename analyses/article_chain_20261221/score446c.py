"""Only after locking responses. Cross-check all baseline and subgroup counts."""
from bisect import bisect_right
from collections import defaultdict, Counter
import json
import zlib

from capture445 import c, sequence, require, load, seal_digest
from score440 import render, LEN
from score445 import permutations, score_group
from phase_pair_evidence446 import POLICIES


def stats(dest, rows):
    for group in dest:
        group["n"] += 1
        for k,r in rows.items():
            group[k + "_h"] += min(v[0] for v in r)
            group[k + "_e"] += max(v[1] for v in r)


def hit(mask,q):
    require(mask > 0)
    return int(mask == 1<<q), int(not mask & 1<<q)


def extra(row, rec, seq, predictions, dest, policies=POLICIES):
    labels = [r["time_s"] for r in row["truth"]]
    end = row["observation_end_s"]
    log = c.ref.direct(row)
    links = c.ref.compatibility(log, row["clients"])
    data = {i:p for i,p in zip((i for _,i,_ in seq if i is not None), predictions, strict=True)}
    waiting = 0
    for pos,(t,i,e) in enumerate(seq):
        if i is None:
            waiting -= 1
            continue
        waiting += 1
        if waiting != 1 or pos+1 >= len(seq):
            continue
        tj,j,ev = seq[pos+1]
        if j is None or tj >= end:
            continue
        unknown = links[i][0] == "ambiguous"
        if not unknown and e["status"] == ev["status"]:
            continue
        orientations = (0,1) if unknown else (c.ref.ACTORS.index(links[i][0]),)
        tags = ["disputed" if unknown else "different"]
        if all(e[k] == ev[k] for k in ("path","target","method")):
            tags.append(tags[0]+"_route")
        states = [row["truth"][bisect_right(labels,s)-1]["state"] for s in (t,tj)]
        require(not unknown or states[0] == states[1])
        for lane in (0,1):
            q = states[1-orientations[0]] if lane else 0
            values = {}
            for m,name in enumerate(policies):
                values[name] = [hit(data[(i,j)[rev ^ lane]][m][lane],q) for rev in orientations]
            for tag in tags + [tags[0]+"_q"+str(q)]:
                stats([d[tag] for d in dest],values)
        pair = {}
        for m,name in enumerate(policies):
            vals = []
            for rev in orientations:
                left = hit(data[i][m][rev],states[0] if rev else 0)
                right = hit(data[j][m][1-rev],0 if rev else states[1])
                vals.append((left[0]*right[0],max(left[1],right[1])))
            pair[name] = vals
        stats([d[tags[0]+"_pairs"] for d in dest],pair)
    by_t = {event["received_s"]:idx for idx,event in log.items()}
    for lane,role in enumerate(c.ref.ACTORS):
        times = [r["time_s"] for r in row["clients"] if r["actor"] == role]
        history, prev = (), 0
        for r in rec["rows"]:
            if r[5] != role:
                continue
            count = bisect_right(times,r[7])
            history = (history + (None,)*(count-prev))[-3:]
            if None in history:
                q = r[6]
                answers = data[by_t[r[7]]]
                values = {k:[hit(p[lane],q)] for k,p in zip(policies,answers,strict=True)}
                for tag in ("gap","gap_q"+str(q)):
                    stats([d[tag] for d in dest],values)
            history, prev = history[-2:] + (1,), count+1


def score(blocks,pins,smoke,*,policies=POLICIES,early=False):
    source = c.inputs(False)
    totals = defaultdict(dict)
    cuts = defaultdict(lambda:defaultdict(Counter))
    for block,pin in zip(blocks,pins,strict=True):
        src,_,row,rec = next(source)
        bundle = json.loads(zlib.decompress(block))
        require(seal_digest(bundle) == pin and bundle[:2] == [src,rec["id"]])
        seq = sequence(row)
        edges,audit = permutations(row,seq)
        extra(row,rec,seq,bundle[2],(cuts[src],cuts["total"]),policies)
        for index,name in enumerate(policies):
            ends = score_group(row,seq,bundle[2],edges,index)
            for s in (src,"total"):
                row_sum = totals[s].setdefault(name,[[0]*LEN,[0]*LEN])
                for i in (0,1):
                    row_sum[i] = list(map(int.__add__,row_sum[i],ends[i]))
    archive = {src:{m:render(pair) for m,pair in g.items()} for src,g in totals.items()}
    if early and not smoke:
        require(next(source,None) is None)
        prev = load("results446c.json")
        for src, table in archive.items():
            for mode in ("backoff","late"):
                require(table[mode] == prev["archive"][src][mode])
                for name,r in cuts[src].items():
                    for metric in ("h","e"):
                        require(r[mode+"_"+metric] == prev["cuts"][src][name][mode+"_"+metric])
    elif not smoke:
        require(next(source,None) is None)
        prev = load("results446b.json")
        for src, table in archive.items():
            for mode in ("batch","backoff"):
                require(table[mode] == prev["archive"][src][mode])
                x = "invariant" if mode == "batch" else mode
                for cut in ("disputed","different"):
                    target = prev[cut][src]["handle"][x]["worst"]
                    require(cuts[src][cut]["n"] == target["n"])
                    for metric in ("h","e"):
                        require(cuts[src][cut+"_pairs"][mode+"_"+metric] == target["pair_"+metric])
            require(cuts[src]["gap"]["n"] == load("results445.json")["gaps"][src]["gap"]["n"])
            for name in ("batch","weighted","strong","conflict"):
                for metric,k in (("h","bound"),("e","miss_bound")):
                    v = cuts[src]["disputed"][name+"_"+metric]
                    require(table[name]["unresolved"][k] == [v,v])
    return dict(archive=archive, cuts=cuts)
