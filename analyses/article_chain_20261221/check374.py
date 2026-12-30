"""Post hoc verification and archive-only feasibility, never a deployable threshold."""
from collections import Counter, defaultdict
from fractions import Fraction
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture374 import fetch, FEATURES, check
from score374 import evaluate


def direct(rows,y):
    # Rebuild with explicitly materialized train/test masks, no subtracted tables.
    folds, out, sizes = defaultdict(list), [None]*len(y), []
    for i,r in enumerate(rows):
        folds[r[4]].append(i)
    for ids in folds.values():
        banned = {rows[i][5] for i in ids}
        train = [(r,v) for r,v in zip(rows,y) if r[5] not in banned]
        check(not {r[4] for r,_ in train} & {rows[i][4] for i in ids},"type overlap")
        sizes.append((len(ids),len(y)-len(train)-len(ids),len(train)))
        a, b = 1+sum(v for r,v in train), 2+len(train)
        for i in ids:
            out[i]={"prior":(a,b)}
        for name,cols in FEATURES.items():
            if not cols:
                continue
            def k(r):
                return tuple(r[j] for j in cols)
            totals = defaultdict(lambda:[0,0])
            for r,v in train:
                totals[k(r)][v]+=1
            for i in ids:
                neg,pos = totals[k(rows[i])]
                out[i][name]=(pos*b+10*a,(neg+pos+10)*b)
    return out,sorted(sizes),list(folds.values())


def certificate(rows,y,cols,bound):
    """Prove infeasibility from maxima or exhibit a common assignment.
    Only counts are returned. This construction uses the targets themselves.
    """
    cells = defaultdict(Counter)
    n = Counter(y)
    for r,v in zip(rows,y,strict=True):
        cells[tuple(r[j] for j in cols)][v]+=1
    needed = [(4*n[i]+4)//5 for i in (0,1)]
    if bound["negative_max"]<needed[0] or bound["positive_max"]<needed[1]:
        return dict(possible=False)
    support = [[0,0],[0,0]]
    used=set()
    for c in (0,1):
        for k,g in sorted(cells.items(),key=lambda z:Fraction(z[1][c],sum(z[1].values())),reverse=True):
            if k not in used and g[c]>g[1-c] and support[c][1]+g[1-c]<=n[1-c]//20:
                used.add(k)
                support[c][0]+=g[c]
                support[c][1]+=g[1-c]
    ok = all(support[c][0]>=needed[c] for c in (0,1))
    return dict(possible=True if ok else None,negative=support[0],positive=support[1])


def main():
    seal=json.loads((HERE/"seal374.json").read_text("utf8"))
    report=json.loads((HERE/"results374.json").read_text("utf8"))
    x,y,meta=fetch()
    pred,sizes,folds=direct(x,y)
    res=evaluate((x,y,meta,pred,sizes),seal)
    check(json.loads(json.dumps(res,allow_nan=False))==report,"external results changed")
    scores=[]
    for ids in sorted(folds,key=len,reverse=True):
        s=dict(n=len(ids),attack=sum(y[i] for i in ids))
        for name in ("M","R","prior"):
            values = [(float(Fraction(*pred[i][name]))-y[i])**2 for i in ids]
            s[name]=sum(values)/len(values)
        scores.append(s)
    summary={}
    for name in ("M","R","prior"):
        summary[name]=sum(s["n"]*s[name] for s in scores[1:])/(len(y)-scores[0]["n"])
    panels = {k:v for k,v in FEATURES.items() if k!="prior"}
    panels.update(M_rule=(0,1,2,4,5),R_rule=(0,1,2,3,4,5))
    result=dict(source=seal["archive"],folds=scores,without_largest=summary,
                better=sum(s["R"]<s["M"] for s in scores),
                worse=sum(s["R"]>s["M"] for s in scores),
                certificate={k:certificate(x,y,cols,res["bounds"][k]) for k,cols in panels.items()})
    target=HERE/"check374.json"
    if target.exists():
        check(json.loads(target.read_text("utf8"))==result,"result changed")
    else:
        with target.open("x", encoding="utf8",newline="\n") as f:
            json.dump(result,f,sort_keys=True,indent=2)
            f.write("\n")
    print("full replay by direct training masks",scores[0],summary,result["better"],result["worse"])
    print(result["certificate"])


if __name__=="__main__":
    main()
