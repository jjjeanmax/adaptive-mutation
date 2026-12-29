"""Post-hoc empirical bounds for a fixed decision function. Never use future fields at issue."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score323b

OUT = HERE/"bounds323b.json"


def coverage(classes, unknown_may_answer, budget):
    # Dynamic program. In each class all nonzero labels have one common type.
    # An incident singleton sacrifices all routine members. Every other
    # class may abstain to avoid exclusions. Ignore minimum q0 hits for an
    # optimistic *upper* bound on the incident hits.
    maxima = {}
    for q in (3,5):
        reachable = {0:0}
        for key,labels in classes.items():
            if not labels[q] or (not unknown_may_answer and key[2]==63):
                continue
            assert not labels[8-q] and set(labels)<={0,q}
            old = list(reachable.items())
            for cost,hits in old:
                new = cost+labels[0]
                if new<=budget:
                    reachable[new] = max(reachable.get(new,0),hits+labels[q])
        maxima[q] = reachable
    possible = [(x,y) for i,x in maxima[3].items() for j,y in maxima[5].items() if i+j<=budget]
    joint = max(x+y for x,y in possible)
    worst = max(min(x,y) for x,y in possible)
    return dict(max_joint=joint,max_smaller=worst,required_extra=320-joint)


def protect(cells):
    # An observation class permits release of a whole document or only the
    # currently known assignment. Compare the attainable endpoints in this sample.
    reachable = {0:0}
    changes = Counter()
    for n,win,loss in cells.values():
        changes[n,win,loss]+=1
        for harm,prevented in list(reachable.items()):
            val = reachable.get(harm+loss,0)
            reachable[harm+loss] = max(val,prevented+win)
    return dict(patterns=[[*k,v] for k,v in sorted(changes.items())],
                best_free=reachable[0],best=max(reachable.values()),
                min_cost_at_best=min(h for h,v in reachable.items() if v==max(reachable.values())),
                points=[[h,v] for h,v in sorted(reachable.items())])


def run():
    table = score323b.data()
    variants = defaultdict(lambda:defaultdict(Counter))
    cells = defaultdict(lambda:[0,0,0])
    for (v,f,c,p,s),row in table.items():
        if p!=1:
            continue
        control = table[v,f,c,0,s]
        strict = table[v,f,c,3,s]
        # All facts allowed in 323B except the ordering, clock, and opaque
        # invocation id. The nominal column and field type are known.
        prefix = (v,row["evidence"],row["mask"])
        assert row["phase"] in (0,f)
        real = row["allowed"]
        future = control["used"],tuple(map(tuple,control["values"]))
        for name,extra in (("visible",()),("plus_true_assignment",(real,)),
                           ("plus_future",future),("plus_both",(real,*future))):
            variants[name][prefix+extra][row["phase"]] += 1
        base = cells[prefix]
        base[0]+=1
        base[1]+=bool(row["target"]-strict["received"])
        if not row["target"]:
            base[2]+=len((control["saved"] & real)-strict["saved"])
    out = {}
    for name,classes in variants.items():
        totals = sum(classes.values(),Counter())
        assert totals==Counter({0:560,3:200,5:200})
        out[name] = dict(classes=len(classes),upper=sum(max(c.values()) for c in classes.values()),
                         optimistic=coverage(classes,True,28),binding=coverage(classes,False,28))
    out["binary_filter"] = protect(cells)
    return out


if __name__=="__main__":
    result = run()
    body = json.dumps(result,sort_keys=True,indent=2)+"\n"
    if sys.argv[1:]==["--write"]:
        with OUT.open("x",encoding="utf-8",newline="\n") as f:
            f.write(body)
    elif len(sys.argv)!=1 or OUT.read_text(encoding="utf-8")!=body:
        raise ValueError("different results")
    result["binary_filter"].pop("points")
    print(result)
