"""Retrospective independent counts, time overlap and observability at fixed cost."""
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
import sys
from limits68 import ALL, require, verify, bound

HERE = Path(__file__).resolve().parent / "consumer69"


def load(mode):
    base = HERE / mode

    def stream(name):
        with gzip.open(base / (name+".jsonl.gz")) as fd:
            yield from map(json.loads, fd)

    with gzip.open(base / "plan.json.gz") as fd:
        schedule = json.load(fd)
    owner, receiver = stream("owner"), stream("receiver")
    rows = []
    overlap = 0
    for i, pair in enumerate(stream("observed")):
        selected = schedule["lanes"][i]
        attempts = [next(receiver), next(receiver)]
        active = max(r["start"] for r in attempts) < min(r["finish"] for r in attempts)
        overlap += active
        for j, r in enumerate(attempts):
            p = pair["input"][j]
            ack = pair["updates"][j]
            request = p["request"]
            status = "missing"
            unit = None
            if request is not None:
                status = ("peer" if request["attempt"] != p["attempt"] else
                          "old" if request["version"] != 2 else "present")
                if status == "present":
                    unit = dict(p["mapping"])[request["slot"]]
            signals = (tuple(ack["actual"]["values"]), tuple(ack["copy"]["bits"]))
            attrs = sorted((u == p["destination"], u in p["route"], u in p["budget"],
                            u in p["eligible"], u == unit) for u in p["accounts"])
            key = (signals, tuple(attrs), status)
            # Labels, collection plan and elapsed times are not prediction inputs.
            assigned = next(owner)
            require(p["attempt"] == r["attempt"] == assigned["attempt"])
            actual = p["accounts"][r["units"].index(1)]
            require(actual == p["destination"] and r["prepared"] == ack["copy"])
            selected_dest, = assigned["chain"]
            mechanism, = [idx for idx, tab in enumerate(r["rows"], 1) if tab]
            q = ALL[0 if selected_dest == actual else mechanism]
            t = ack["received"]
            lag = t - r["opened"]
            due = r["start"] < t < r["finish"] and lag < 250000000
            fields = schedule["plan"][i]
            paper, = set(p["route"]).intersection(p["budget"])
            rows.append(dict(id=i, key=key, truth=q, due=due, commit=due and t < r["committing"],
                             lag=lag, answers=ack["answers"], selected=j==selected, overlap=active,
                             tech=(key, r["catalog"], fields[1], fields[2]),
                             state=fields[-1] if j==selected else "fresh",
                             copy_ready=r["prepared"]["at"] < r["start"],
                             outside=actual not in p["eligible"], requested=unit,
                             same=unit==paper, selected_dest=selected_dest, actual=actual))
    require(len(rows) == 2*len(schedule["lanes"]) and next(owner, None) is next(receiver,None) is None)
    return rows, overlap


def recount(mode):
    rows, overlap = load(mode)
    fixed = json.loads((HERE / "result.json").read_bytes())[mode]
    main = [x for x in rows if x["selected"]]
    verify(main, fixed["total"])
    verify([x for x in rows if not x["selected"]], fixed["control"])
    for q, ref in fixed["truth"].items():
        verify([x for x in main if x["truth"] == q],ref)
    for s, ref in fixed["state"].items():
        verify([x for x in main if x["state"] == s],ref)
    for x in rows:
        a = x["answers"]["joint"]["phases"]
        require(set(a) <= set(x["answers"]["joint_raw"]["phases"]))
        require((x["truth"] not in a) == (x["same"] and
                x["requested"] != x["selected_dest"] and not x["outside"]))
        require(len(a)==1 or x["truth"] in a)
    if mode == "smoke":
        return {"rows":len(rows)}
    frozen = {}
    groups = defaultdict(list)
    for x in main:
        signature = tuple(tuple(a["phases"]) for _,a in sorted(x["answers"].items()))
        require(frozen.setdefault(x["key"],signature) == signature)
        groups[x["key"]].append(x)

    def collision(key):
        v = groups[key]
        return len({x["truth"] for x in v}) > 1

    mixed = [k for k in groups if collision(k)]
    excluded = [x for x in main if x["truth"] not in x["answers"]["joint"]["phases"]]
    def pack(items):
        return dict(n=len(items), timely=sum(x["due"] and [x["truth"]]==x["answers"]["joint"]["phases"]
                                             for x in items),
                    excluded=sum(x["truth"] not in x["answers"]["joint"]["phases"] for x in items),
                    same=sum(x["same"] for x in items))
    def pairs(active):
        stats=Counter()
        for a,b in zip(rows[::2],rows[1::2]):
            if a["overlap"] != active or (a["truth"]=="q0") == (b["truth"]=="q0"):
                continue
            stats["n"] += 1
            stats["both"] += all(x["due"] and [x["truth"]]==x["answers"]["joint"]["phases"] for x in (a,b))
            stats["excluded"] += any(x["truth"] not in x["answers"]["joint"]["phases"] for x in (a,b))
        return dict(stats)

    # Same visible request, language, work size, catalog, and both predictions, different references.
    examples = []
    for x in excluded:
        if x["state"]!="fresh" or not x["due"]:
            continue
        for y in groups[x["key"]]:
            if y["state"]=="fresh" and y["due"] and x["truth"]!=y["truth"]:
                examples.append((x["tech"]!=y["tech"],x["id"],y["id"],x["truth"],y["truth"],
                                 x["answers"]["joint"]["phases"]))
    best = min(examples, default=None)
    detail = {}
    for q in ALL:
        subset = [x for x in main if x["truth"]==q]
        detail[q] = dict(n=len(subset), due=sum(x["due"] for x in subset),
                         required=(4*len(subset)+4)//5,
                         quota=len(subset)//20,
                         excluded_mixed=sum(x["truth"] not in x["answers"]["joint"]["phases"]
                                            and x["key"] in mixed for x in subset))
    return dict(overlap=overlap, prepared_before_start=sum(x["copy_ready"] for x in rows),
                simultaneous=pack([x for x in main if x["overlap"]]),
                sequential=pack([x for x in main if not x["overlap"]]),
                pairs_simultaneous=pairs(True), pairs_sequential=pairs(False),
                collision=best, excluded=pack(excluded), phases=detail, base=bound(main),
                due=bound(main,when="due"), more=bound(main,projection="tech"),
                inside=pack([x for x in main if not x["outside"]]),
                agreed_inside=pack([x for x in main if x["same"] and not x["outside"]]),
                outside=pack([x for x in main if x["outside"]]))


if __name__=="__main__":
    require(sys.argv[1:] in ([],["--record"]))
    results={mode:recount(mode) for mode in ("full","smoke")}
    path=HERE.parent/"recount69.json"
    if sys.argv[1:]:
        with path.open("x", encoding="utf-8", newline="\n") as f:
            json.dump(results,f,indent=2,sort_keys=True)
            f.write("\n")
    require(json.loads(path.read_bytes())==json.loads(json.dumps(results)))
    print(results["full"]["agreed_inside"],results["full"]["collision"])
