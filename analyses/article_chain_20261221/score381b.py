"""Cross-site history comparison, aggregate results only. See PLAN381B."""
from collections import Counter, defaultdict
from itertools import groupby
import json
from pathlib import Path
import sys
import datetime as dt
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture381 as old
from phase_context_history381 import (Corroboration, ContextHistory,
    reduce_snapshot, SAME, NEW, UNKNOWN)

# The reference segment from RouteViews is confined to the scoring step.
OTHER = "31.56.24.0/24"
WINDOWS = ("110000", "111800", "111820", "111900")
SECOND = ("040000","050000","060000","070000")
MODES = ("full", "first_day", *map(str,range(8)))


def get_upx(tag):
    day = dt.datetime.strptime("202502"+tag,"%Y%m%d%H%M").replace(tzinfo=dt.timezone.utc)
    named = day.strftime("%Y-%m-%dT%H:%M")
    url = f"{old.BASE}?resource={OTHER}&timestamp={named}"
    with urlopen(url, timeout=30) as f:
        doc = json.load(f)
    body = doc["data"]
    old.check(doc["status"]=="ok" and body["resource"]==OTHER and
              body["timestamp"]==named+":00" and len(body["bgp_state"])==body["nr_routes"],"archive")
    rows = [(r["source_id"], r.get("path")) for r in body["bgp_state"] if r["target_prefix"]==OTHER]
    return int(day.timestamp()), rows


def independent(rows):
    by = defaultdict(set)
    for k,raw in rows:
        path = (tuple(x for x,_ in groupby(raw))
                if raw and len(raw)<=4096 and all(type(x) is int and 0<x<4294967296 for x in raw)
                else None)
        by[k].add(path)
    return {k:next(iter(v)) if len(v)==1 else None for k,v in by.items()}


def history(states, train, mode):
    pairs = []
    actual = set()
    for tag in train:
        if mode=="first_day" and tag!=train[0]:
            continue
        stamp,rows = states[tag]
        take = [(k,p) for k,p in rows if not mode.isdecimal() or int(old.sha(k),16)%8!=int(mode)]
        actual.update(x[-2:] for x in independent(take).values() if x and len(x)>1)
        pairs.append((stamp,take))
    return ContextHistory(pairs), actual


def tally(vals):
    c = Counter(vals)
    old.check(set(c)<=set(old.LABELS),"status")
    return [c[tag] for tag in old.LABELS]


def check_site(paths, groups, prediction, revised):
    # Recompute leave-site-out double majority directly for every distinct
    # pair of site and edge, without using the observer's voting tables.
    freq = defaultdict(list)
    for k,path in paths.items():
        freq[groups[k]].append(path[-2:] if path and len(path)>=2 else None)
    tests = {}
    for k,p in prediction.items():
        expected = p
        if p==NEW:
            key = g,edge = groups[k],paths[k][-2:]
            if key not in tests:
                pools = [rows for group,rows in freq.items() if group!=g]
                votes = sum(rows.count(edge)>len(rows)/2 for rows in pools)
                tests[key] = NEW if len(pools)>=2 and votes>len(pools)/2 else UNKNOWN
            expected = tests[key]
        old.check(expected==revised[k],"different cross-site verdict")


def cases(states, train, mode, primary=None):
    observer, links = history(states, train, mode)
    outcomes = {}
    normalized = {}
    table = {}
    for tag,(stamp,items) in states.items():
        if tag in train:
            continue
        paths = independent(items)
        old.check(paths==reduce_snapshot(items),"paths")
        groups = {k:k.split("-",1)[0] for k in paths}
        old.check(all(v.isdecimal() and "-" in k for k,v in groups.items()),"site keys")
        sites = set(groups.values())
        voted = Corroboration(items,groups)
        seen = observer.evaluate(stamp,items)
        first = {k:p.edge for k,p in seen.items()}
        for k,r in paths.items():
            label = UNKNOWN if not links or not r or len(r)<2 else (SAME if r[-2:] in links else NEW)
            old.check(first[k]==label,"independent link check")
        final = {k:voted.decision(k,p) for k,p in first.items()}
        check_site(paths,groups,first,final)
        if primary:
            old.check(tally(first.values())==primary[tag]["edge"],"changed first analysis")
        outcomes[tag] = dict(edge=first,vote=final,
                             endpoint={k:r.endpoint for k,r in seen.items()})
        normalized[tag] = paths
        row = {name:tally(q.values()) for name,q in outcomes[tag].items()}
        row["sites"] = len(sites)
        if mode=="full":
            drop = [sum(voted.decision(k,p,frozenset({s}))==NEW for k,p in first.items())
                    for s in sites]
            row["drop_one_site_new_range"] = [min(drop),max(drop)] if drop else []
            row["one_site"] = tally(SAME if p==SAME else UNKNOWN for p in first.values())
        table[tag] = row
    return table, outcomes, normalized


def match(out,paths,a,b):
    common = paths[a].keys() & paths[b].keys()
    eq = {k for k in common if paths[a][k] and paths[b][k]
          and paths[a][k][-1]==paths[b][k][-1]}
    tab = dict(union=len(paths[a].keys() | paths[b].keys()), both=len(common), equal=len(eq))
    for mode in out[a]:
        tab[mode] = sum(out[a][mode][k]==NEW and out[b][mode][k]==SAME for k in eq)
    return tab,eq


def first_study():
    base = json.loads((HERE/"results381.json").read_bytes())
    states = {}
    for tag in base["metadata"]:
        state, meta = old.read_state(tag)
        old.check(meta==base["metadata"][tag], "different snapshot")
        states[tag] = state
    result = {}
    for mode in MODES:
        table, results, paths = cases(states,old.TRAIN,mode,base["variants"][mode]["cases"])
        tabs, equal = zip(*(match(results,paths,a,b) for a,b in old.PAIRS))
        common = set.intersection(*equal)
        two = sum(all((results[a]["vote"][k],results[b]["vote"][k])==(NEW,SAME)
                      for a,b in old.PAIRS) for k in common)
        result[mode] = dict(tables=table, paired=tabs, both_correct=two, common=len(common),
                            seal=old.digest(results))
    return result


def segment(path):
    # This external description is used for evaluation only and has no
    # endpoint in common with the final edge other than its first vertex.
    return bool(path) and any(path[i:i+4]==(3257,400282,52863,7195) for i in range(len(path)-3))


def other_study():
    states = {tag:get_upx(tag) for tag in SECOND+WINDOWS}
    source = {t: old.digest(sorted(rows,key=repr)) for t,(_,rows) in states.items()}
    result = {}
    good, bad, after = WINDOWS[1:]
    for mode in MODES:
        table,outputs,paths = cases(states,SECOND,mode)
        sealed = old.digest(outputs)
        linked = {t:{k for k,p in paths[t].items() if segment(p)} for t in WINDOWS}
        tab,identical = match(outputs,paths,bad,good)
        changed = (identical & linked[bad])-linked[good]
        check = {"before":len(linked[good]),"at":len(linked[bad]),"after":len(linked[after]),
                 "changed_pair_n":len(changed)}
        for rule in outputs[bad]:
            check[rule] = tally(outputs[bad][rule][k] for k in linked[bad])
            check[rule+"_paired"] = sum(outputs[bad][rule][k]==NEW and outputs[good][rule][k]==SAME
                                        for k in changed)
        model,_ = history(states,SECOND,mode)
        # One published paired example from a separate collector service.
        ref = model.evaluate(states[bad][0],[
            ("normal",[49788,1299,140627,140627,140627]),
            ("during",[49788,1299,3257,400282,52863,7195,140627])])
        reference = {k:[v.endpoint,v.edge] for k,v in ref.items()}
        result[mode] = dict(windows=table, paired=tab, independent_segment=check,
                            published=reference, seal=sealed)
    return dict(hashes=source,results=result)


if __name__=="__main__":
    task,flag = sys.argv[1:]
    old.check(task in ("first","other") and flag in ("--capture","--verify"),"args")
    path = HERE/f"results381b_{task}.json"
    old.check(flag=="--verify" or not path.exists(), "preserve first aggregate")
    output = first_study() if task=="first" else other_study()
    if flag=="--capture":
        with path.open("x", encoding="utf-8",newline="\n") as f:
            json.dump(output,f,sort_keys=True,indent=1)
            f.write("\n")
    else:
        old.check(json.loads(path.read_bytes())==json.loads(json.dumps(output)), "different result")
    print(task, old.digest(output))
