"""Cross-check all endpoint results without the operational decision or SQL code."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random

HERE = Path(__file__).resolve().parent
ARMS = ("control", "stop", "count", "keep", "phase", "oracle")
STATES = ("edge", "error", "late_error", "withdraw")
GOALS = ("ordinary", "rim", "core")
KINDS = ("links", "body")
OPTIONS = ("flex", "fixed")


def check(ok, *info):
    if not ok:
        raise ValueError(info)


def rebuild(seed):
    rng = Random(seed)
    blocks = []
    for _ in range(24):
        n = rng.randint(12,22)
        h = rng.randint(6,n-3)
        v = h+rng.randint(1,min(3,n-h-1))
        blocks.append(((n,h-3,h,v),rng.sample(range(10000,10000000),2*n)))
    order = list(product(range(24), KINDS, STATES, OPTIONS, GOALS))
    rng.shuffle(order)
    for key in order:
        i,kind,state,choice,goal = key
        block,items = blocks[i]
        n,lo,h,v = block
        x = h if state=="edge" else v
        fixed = choice=="fixed"
        pins = [list(range(x))+[n] if fixed else [0,1,n], [n-1,2*n-1]]
        origin = set(range(x)) | set(range(n,2*n-x))
        raw = [(p//n,p,int(p not in origin)) for p in range(2*n)]
        all_rows = {}
        sequence = rng.sample(ARMS,6)
        for arm in ARMS:
            drop = state=="withdraw"
            over = x>h and not drop
            use_keep = arm in ("keep","phase") or (arm=="oracle" and goal!="ordinary")
            if over and (arm=="stop" or (use_keep and fixed)):
                drop = True
            first = origin.copy()
            if over and not drop and (arm=="count" or use_keep):
                first -= set(range(h,x))
                end = 2*n-int(use_keep)
                first |= set(range(end-x+h,end))
            receipt = [] if drop else [(p,int(p not in first)) for p in range(2*n)]
            by_address = [set(p for p,r in receipt if r==addr) for addr in range(2)]
            sums = []
            for j in (0,1):
                ids = set(pins[j]) & by_address[j]
                sums.append((len(ids), sum(items[p] for p in ids) if ids else None))
            y = []
            if goal!="ordinary":
                target = (0,1) if goal=="core" else (h-1,h)
                vals = [items[p] for p in target if p in by_address[0]]
                if kind=="body":
                    y = [(a,None) for a in vals]
                elif len(vals)==2:
                    y = [vals]
            all_rows[arm] = receipt,sums,y
        yield key,block,items,raw,pins,sequence,all_rows


def main():
    report = json.loads((HERE/"results373c.json").read_text("utf8"))
    seal = json.loads((HERE/"seal373c.json").read_text("utf8"))
    refs = list(rebuild(int(seal["seed"])))
    check(seal==report["seal"] and len(refs)==seal["blocks"]==1152)
    raw = json.dumps(refs,sort_keys=True,separators=(",",":")).encode()
    check(sha256(raw).hexdigest()==seal["reference"],"receiver reconstruction")
    counts = defaultdict(Counter)
    triples = defaultdict(dict)
    for key,block,items,raw,pins,_,arms in refs:
        i,kind,state,choice,goal = key
        n,lo,h,v = block
        if state!="withdraw":
            triples[key[:-1]][goal] = (block,raw,pins)
        for rule,(receipt,sums,y) in arms.items():
            valid = bool(receipt)
            x = sum(s==0 for p,s in receipt if p<n)
            over = valid and not lo<=x<=h
            good = all(sums[j][0]==len(pins[j]) for j in (0,1))
            amount = len(set(receipt)-{(p,s) for _,p,s in raw})
            win = len(y)==(1 if kind=="links" else 2)
            before = len(arms["control"][2])==(1 if kind=="links" else 2)
            revoked = state=="withdraw"
            row = dict(n=1,revoked=revoked,eligible=not revoked,committed=valid,over=over,
                       primary=good,usable=good and not over,ordinary=not revoked and goal=="ordinary",
                       ordinary_done=good and goal=="ordinary",assigned=goal!="ordinary",
                       goal_base=before, goal=win,prevented=before and not win,
                       stopped=not valid and not revoked,exchanges=amount>0,positions=amount)
            for s in ("all",choice,state,goal,kind,choice+"/"+goal,choice+"/"+state):
                counts[rule+"/"+s].update(row)
    check(counts==report["counts"] and report["equal"]==1920)
    for clock in report["timing"].values():
        check(clock["n"]==864 and 0<clock["median"]<=clock["p95"]<=clock["maximum"])
    feasible = 0
    for group in triples.values():
        check(group["ordinary"]==group["rim"]==group["core"])
        (n,lo,h,_),raw,pins = group["ordinary"]
        # For a primary-satisfying matrix, each of the four counts has a lower
        # bound given by the required parts already assigned to that recipient.
        ok = [x for x in range(lo,h+1) if all(
            sum(p//n==d for p in pins[s]) <= (x if s==d else n-x)
            for d,s in product(range(2),repeat=2))]
        feasible += bool(ok)
        check({0,1} <= set(pins[0]))
    check(len(triples)==288 and feasible==192)
    for rule in ARMS[:-1]:
        t = counts[rule+"/all"]
        check(t["goal"]>=t["ordinary_done"])
        if t["over"]==0:
            check(t["ordinary_done"]<=feasible)
    print("1152 x 6 receipts reconstructed, all counts agree")
    print("ordinary jobs feasible without excess:",feasible,"of",len(triples),
          "Each completed ordinary twin also permits the core objective for its twin.")


if __name__=="__main__":
    main()
