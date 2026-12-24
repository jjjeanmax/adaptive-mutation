"""Passive lead times for frozen r06 matched reads. No model predictions or event export."""
from collections import defaultdict
from decimal import Decimal, localcontext
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paired112 as paired
from binding108 import clock, SCALE, key, require, returns_for
from prior109 import earliest
from score112 import ALL, feed, read, sha, stats, HERE
from start_verify112 import archived

MODES = ALL+("start112",)
STEPS = (0, 1, 5, 10, 20, 50)
COSTS = (0, 1, 5)
MS = 1_000_000*SCALE
HORIZON = 24_000*MS
KINDS = ("direct", "either_get", "chain")


def describe(values):
    """Decimal nanoseconds on the recorded axis. Nearest ranks except the median."""
    seq = sorted(values)
    n = len(seq)
    if not n:
        return dict(n=0)
    def ns(v, d=1):
        return format(Decimal(v)/(SCALE*d), "f")
    return dict(n=n, min_ns=ns(seq[0]), p05_ns=ns(seq[(5*n-1)//100]),
                median_ns=ns(seq[(n-1)//2]+seq[n//2], 2),
                p95_ns=ns(seq[(95*n-1)//100]), max_ns=ns(seq[-1]))


def possible(at, returned, step, cost):
    """Ideal upper bound. Real packets use strictly earlier arrivals only."""
    if at is None:
        return False
    if step:
        period = step*MS
        cut = max(200*MS, (at//period+1)*period)
    else:
        cut = at
    return cut+cost*MS < min(returned, HORIZON)


def both(rows):
    """Count the left, right and joint predicates for the fixed pair denominator."""
    return [sum(a for a,b in rows), sum(b for a,b in rows), sum(a and b for a,b in rows)]


def stats_for(data):
    """Each point is (at collector, client log time). Keep missing and post-return rows."""
    def count(fn):
        return both([tuple(fn(*p) for p in pair) for pair in data])
    margin = [[end-at for party in data for at,end in [party[k]] if at is not None] for k in (0,1)]
    return dict(n=len(data), present=count(lambda t,e:t is not None),
                lead=[describe(values) for values in margin],
                before={str(step):{str(cost):count(lambda t,e:possible(t,e,step,cost))
                                   for cost in COSTS} for step in STEPS})


def linked(row, item, first):
    """Check the archived adjacent peer GET, flow and direct GET structure only."""
    i = item.event
    require(i >= 2, "short relay record")
    a,b,c = row["events"][i-2:i+1]
    require((a["source"],b["source"],c["source"]) == ("http","flow","http")
            and a["target"] == "peer" and c["target"] != "peer"
            and c["path"].startswith("/relay/") and a["path"].startswith("/records/")
            and a["path"].rsplit("/",1)[1] == c["path"].rsplit("/",1)[1]
            and a["method"] == c["method"] == "GET" and a["status"] == c["status"] == 200
            and a["bytes"] == b["bytes"] == c["bytes"] == 1212
            and first[i] == clock(a["occurred_s"])
            and a["occurred_s"] <= a["received_s"] < b["occurred_s"] <= b["received_s"]
            < c["occurred_s"] <= c["received_s"], "not one adjacent relay group")
    return a,b,c


def marker(e):
    return ("http", *key(e)) if e["source"] == "http" else ("flow",e["occurred_s"],e["bytes"])


def delivered(original, events):
    ref = {}
    for e in original:
        if e["source"] in ("http", "flow"):
            k = marker(e)
            require(k not in ref, "ambiguous source key")
            ref[k] = clock(e["received_s"])
    out = {}
    for e in events:
        if e["source"] in ("http", "flow"):
            k = marker(e)
            stamp = clock(e["received_s"])
            require(k in ref and k not in out and ref[k] <= stamp, "ambiguous delivered key")
            if stamp < HORIZON:
                out[k] = stamp
    return out


def available(triple, mapping):
    a,b,c = [mapping.get(marker(e)) for e in triple]
    return dict(direct=c, either_get=min((x for x in (a,c) if x is not None),default=None),
                chain=min((x for x in (a,b,c) if x is not None),default=None))


def cohorts(groups, records):
    selected = defaultdict(set)
    for group in groups.values():
        for pair in group:
            for item in pair:
                selected[item.run_id].add(item)
    starts, ends, chains = {}, {}, {}
    for uid, items in selected.items():
        row = records[uid]
        first = earliest(row["events"])
        returned = returns_for(row, items)
        clients = {clock(c["time_s"]):c for c in row["clients"]}
        require(len(clients) == len(row["clients"]), "client clock collision")
        for item in items:
            triple = linked(row,item,first)
            end = returned[item.event]
            client = clients[end]
            require(client["actor"] == item.role and client["status"] == 200
                    and end > clock(triple[2]["received_s"]), "caller")
            chains[item] = triple
            ends[item] = end
            starts[item] = client["latency_ms"]
    return selected, chains, ends, starts


def ground(group, chains, ends, starts):
    """Durations are recorded separately. No exact start is imputed."""
    out = []
    for side in (0,1):
        items = [pair[side] for pair in group]
        direct = [chains[x][2] for x in items]
        out.append(dict(
            client_elapsed=describe(Decimal(str(starts[x]))*MS for x in items),
            service_elapsed=describe(Decimal(str(e["latency_ms"]))*MS for e in direct),
            registration_to_collector=describe(clock(e["received_s"])-clock(e["occurred_s"])
                                                for e in direct),
            registration_to_return_log=describe(ends[x]-clock(chains[x][2]["occurred_s"])
                                                 for x in items),
            internal_to_direct_collection=describe(clock(chains[x][2]["received_s"])
                                            -clock(chains[x][0]["received_s"]) for x in items)))
    return out


def arrivals(root, mode, records):
    if mode == "original":
        for row in records.values():
            yield row, row["events"]
    elif mode == "start112":
        for row,events,_,_,_ in archived(root,"start"):
            yield row,events
    else:
        for row,events,_,_ in feed(root,mode):
            yield row,events


def compute(root):
    initial = paired.source.runs(root,"r06")
    records = {r["run_id"]:r for r in initial}
    groups = {name:paired.pairs(initial, first=name=="first") for name in paired.SIZES}
    require({k:len(v) for k,v in groups.items()} == paired.SIZES
            and set(groups["first"]) <= set(groups["any"]), "pair selection")
    selected, chains, ends, starts = cohorts(groups,records)
    ground_stats = {name:ground(group,chains,ends,starts) for name,group in groups.items()}
    old = read("paired112_result")
    traces = dict(old["traces"], start112=read("start_score112_result")["trace"])
    result = {}
    for mode in ("original", *MODES):
        if mode != "original":
            require(sha(HERE/(mode+"_trace.json")) == traces[mode], "changed trace")
        links = {}
        seen = set()
        for row,events in arrivals(root,mode,records):
            uid = row["run_id"]
            require(uid in records and uid not in seen, "run order")
            seen.add(uid)
            if uid in selected:
                known = delivered(records[uid]["events"],events)
                for item in selected[uid]:
                    links[item] = available(chains[item],known)
        require(seen == set(records), "missing streams")
        summary = {}
        for name,group in groups.items():
            summary[name] = {kind:stats_for([tuple((links[x][kind],ends[x]) for x in pair)
                                               for pair in group]) for kind in KINDS}
            direct = summary[name]["direct"]
            if mode == "original":
                cuts = old["original_cut"][name]
                require(direct["before"]["50"]["0"] == [cuts[k+"_before_return"]
                        for k in ("q0","q5","both")], "timing disagreement")
            else:
                ref = (old["schedules"][mode] if mode != "start112"
                       else read("start_score112_result")["pairs"])[name]["confirm"]
                require(direct["present"] == [len(group)-ref[k] for k in
                        ("q0_missing","q5_missing","missing_any")], "changed loss schedule")
        result[mode] = summary
        print(mode, [summary["any"][k]["before"]["0"]["0"] for k in KINDS],flush=True)
    return dict(archive_sha256=paired.source.ARCHIVES["r06"][1], traces=traces,
                order=["q0","q5","both"], ground=ground_stats, schedules=result)


if __name__ == "__main__":
    folder,*flags = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 60
        output = compute(Path(folder))
    stats.write("lead113_result",output,flags)
