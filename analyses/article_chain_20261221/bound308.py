"""Finite sample bounds on the observed Dispatch inputs alone, no predictions."""
from collections import Counter, deque
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import inputs308 as p

CONFIG = ("actual", "age5", "age20", "clock5", "clock20")


def tables(rows, routine=False):
    audit = {k:Counter() for k in CONFIG}
    for r in rows:
        lanes = [p.Dispatch(),p.Dispatch()]
        seen = set()
        for event,j in p.queries(r,"clean"):
            t,slot,kind,method,_,_ = event
            # A clock query only evicts entries older than 2 s. The next
            # observe/vector performs the same eviction at its own timestamp.
            if kind == 0:
                continue
            if kind == 2:
                p.step(lanes,event)
                continue
            target,interval = r["calls"][j][6:8]
            key = slot,interval
            select = target == 1 and key not in seen
            if routine:
                select = r["marks"][j] and method == 0
            seen.add(key)
            if select:
                old = [x for x in lanes[slot].items if x[0] >= t-2000*p.MS]
            actual = p.step(lanes,event)
            if not select:
                continue
            p.check(method == 0)
            for name in CONFIG:
                # The actual ordering, membership of the history and its status
                # are held fixed. Only time resolution is changed. Preserve
                # ties in event order, even after several starts collapse.
                model = p.Dispatch()
                if name.startswith("clock"):
                    unit = int(name[5:])*p.MS
                    at = t//unit*unit
                    items = [(s//unit*unit,m,c) for s,m,c in old]
                else:
                    unit = (1 if name=="actual" else int(name[3:]))*p.MS
                    at = t
                    items = [(at-((at-s)//unit)*unit,m,c) for s,m,c in old]
                model.items = deque(items)
                vector = model.vector(at,method)
                if name=="actual":
                    p.check(vector == actual)
                audit[name][None if vector is None else tuple(vector)] += 1
    return audit


def local(name):
    for row in json.loads((HERE/name).read_bytes())["rows"]:
        calls = [(x["start"], x["slot"], x["method"], x["finish"],
                  x["status"], False, 0, 0) for x in row["calls"]]
        yield dict(calls=calls, stop=10**9, marks=[x["switch"] for x in row["calls"]])


def ratio(x):
    return [x.numerator,x.denominator]


def limits(positive, negative):
    a, n = positive.total(), negative.total()
    p.check(a==879 and n==96 and negative[None]==0)
    common = set(positive) & set(negative)
    p.check(all(x[4]==1 and x[37:39]==(0,0) and x[-1]==0 for x in common))
    items = sorted([(x[0],positive[x],negative[x]) for x in common],
                   key=lambda row:(-Fraction(row[1],row[2]),row[0]))
    p.check(len({i for i,_,_ in items})==len(items))
    free = a - positive[None] - sum(x for _,x,_ in items)
    budget = Fraction(n,20)
    # Knapsack with integral false positives; store best count attainable
    # at or below each budget. Verify against enumeration of the subsets.
    b = int(budget)
    best = [free]*(b+1)
    for _,x,y in items:
        for i in range(b,y-1,-1):
            best[i] = max(best[i],best[i-y]+x)
    check_max = free
    for mask in range(1<<len(items)):
        used = sum(y for j,(_,x,y) in enumerate(items) if mask>>j & 1)
        if used <= b:
            check_max = max(check_max,free+sum(x for j,(_,x,y) in enumerate(items) if mask>>j & 1))
    p.check(best[-1] == check_max)
    # Fractional knapsack counts expected false alarms. Verify by the
    # supporting-line bound minimized at 0 or a likelihood-ratio breakpoint.
    left, gain = budget, Fraction(free)
    for _,x,y in items:
        used = min(left,y)
        gain += Fraction(used,y)*x
        left -= used
    dual = min(free+budget*r+sum(max(0,x-r*y) for _,x,y in items)
               for r in [Fraction(0)]+[Fraction(x,y) for _,x,y in items])
    p.check(gain == dual and gain >= best[-1])
    return dict(common_vectors=len(items),matched_q1=sum(x for _,x,_ in items),
                matched_q0=sum(y for _,_,y in items),items=items, empty=positive[None],
                free=free,deterministic=best[-1],randomized=ratio(gain),
                deterministic_pct=round(100*best[-1]/a,4),randomized_pct=round(float(100*gain/a),4),
                if_empty_may_fire=dict(deterministic=best[-1]+positive[None],
                                       randomized=ratio(gain+positive[None])))


def main(root):
    paths = [HERE/k for k in ("routine308.json","routine308b.json","inputs308.py")]
    paths.append(p.LAB/"phase_lane_dispatch.py")
    out = dict(files={x.name:sha256(x.read_bytes()).hexdigest() for x in paths},
               archive=p.x.p.ARCHIVES["r06"][1], q1=879, q0_per_series=96,
               budget=[24,5], common_columns=["age_ms","q1_count","q0_count"],
               randomized_format="numerator, denominator of expected hits",
               positive_single={}, negative_single={}, bounds={})
    pos = tables(p.corpus(root,"r06"))
    for name in CONFIG:
        out["positive_single"][name] = dict(sorted((x[0],n) for x,n in pos[name].items()
                                                  if x is not None and x[4]==1))
    for file in ("routine308.json","routine308b.json"):
        neg = tables(local(file),True)
        out["bounds"][file] = {k:limits(pos[k],neg[k]) for k in CONFIG}
        out["negative_single"][file] = {k:dict(sorted((x[0],n) for x,n in neg[k].items()))
                                         for k in CONFIG}
        for name,x in out["bounds"][file].items():
            print(file,name,x["items"],x["deterministic"],x["randomized"],flush=True)
    return out


if __name__=="__main__":
    data = main(Path(sys.argv[1]))
    buf = (json.dumps(data,sort_keys=True,indent=1)+"\n").encode("ascii")
    path = HERE/"bound308.json"
    if sys.argv[2:]==["--write"]:
        with path.open("xb") as f:
            f.write(buf)
    else:
        p.check(not sys.argv[2:] and path.read_bytes()==buf)
