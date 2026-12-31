"""Retrospective limits conditional on the frozen 404 observations and models."""
import sys
import json
from pathlib import Path
from collections import Counter, defaultdict
from itertools import product

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture404 import (collect, proof, git, KEY, GRADE, LABELS, table, grades, np, pl,
                        NAMES, save, fetch, width, require, evaluate)

WEIGHTS = ((1,0), (0,1), (1,1), (2,1), (1,2))
OUT = 'results404c.json'


def knapsack(groups, budget, weight):
    # Every class of identical observations is an indivisible yes/no choice.
    # best[k] = maximum TP for a cost *at most* k after the previous group.
    a,b = weight
    capacity = a*budget[0]+b*budget[1]
    best = np.zeros(capacity+1, dtype=np.int64)
    free = 0
    for tp,bp,fp in groups:
        cost = a*bp+b*fp
        if not tp or cost > capacity:
            continue
        if not cost:
            free += tp
        else:
            best[cost:] = np.maximum(best[cost:], best[:-cost]+tp)
    return int(best[-1])+free


def limits(keys, labels, ordered=False):
    counts = defaultdict(lambda:[0,0,0])
    totals = [0,0,0]
    for key, grade in zip(keys, labels, strict=True):
        counts[key][grade] += 1
        totals[grade] += 1
    budget = [v//20 for v in totals[1:]]
    values = tuple(counts.values())
    agree = [0,0,0]
    unique = [0,0,0]
    for group in values:
        for i,k in enumerate(group):
            if sum(group)==1:
                unique[i] += k
            if (group[0]==0 or group[1]+group[2]==0):
                agree[i] += k
    bound = {f'{a},{b}':knapsack(values,budget,(a,b)) for a,b in WEIGHTS}
    result = dict(n=sum(totals), grades=totals, groups=len(values),
                  single=unique, unanimous=agree, max_tp=bound,
                  non_unique_unanimous=[a-b for a,b in zip(agree,unique,strict=True)],
                  cert_upper=min(bound.values()), required=(4*totals[0]+4)//5,
                  tp_bp_pairs=sum(min(t,b) for t,b,f in values),
                  mixed_tp_negative=sum(t>0 and b+f>0 for t,b,f in values))
    require(agree[0]<=result['cert_upper']<=totals[0],"inverted limits")
    if ordered:
        running, limit = [0,0,0], [0,0,0]
        for k in sorted(counts, reverse=True):
            running = [a+b for a,b in zip(running,counts[k],strict=True)]
            if running[1]>budget[0] or running[2]>budget[1]:
                break
            if running[0]>limit[0]:
                limit = running
        result['threshold_best'] = limit
        require(limit[0]<=result['cert_upper'],"threshold outside limits")
    return result


def self_test():
    rng = np.random.default_rng(404)
    for n in range(1,9):
        for _ in range(20):
            rows = rng.integers(0,6,size=(n,3)).tolist()
            budget = rng.integers(0,8,size=2).tolist()
            vectors = [[sum(z[k] for z,f in zip(rows,use,strict=True) if f)
                        for k in range(3)] for use in product((False,True),repeat=n)]
            for a,b in WEIGHTS:
                brute = max(t for t,x,y in vectors if a*x+b*y<=a*budget[0]+b*budget[1])
                require(brute == knapsack(rows,budget,(a,b)),"subset mismatch")
    v=limits([.2,.3,.3,.5,.5],[0,1,1,0,2],True)
    require(v['threshold_best']==[0,0,0] and v['cert_upper']==1,"indivisible")
    return 800


def analyze(meta, signs, pred, raw):
    y = [LABELS.index(k) for k in meta.join(raw,on=KEY).sort(KEY)['grade']]
    require(len(y)==len(signs)==len(pred),"label count")
    result = {}
    for j,name in enumerate(NAMES):
        def inputs():
            for full, history in signs:
                if j==0:
                    yield full
                elif j==1:
                    yield full[1]
                elif j==2:
                    yield (full,width(history[0]))
                else:
                    yield (full,history[j-3])
        v = pred[:,j,:]
        obs = list(inputs())
        consistency = {}
        for key,row in zip(obs,v,strict=True):
            require(consistency.setdefault(key,tuple(row))==tuple(row),"hidden input")
        per = result[name] = dict(
            evidence=limits(obs,y), vector=limits(map(tuple,v),y),
            probability=limits(v[:,0],y,True))
        for fld in ('groups','cert_upper'):
            require(per['evidence'][fld] >= per['vector'][fld] >= per['probability'][fld],
                    "coarsening")
    return result


def run():
    base = json.loads(git("show","HEAD:./seal404.json"))
    prior = json.loads(git("show","HEAD:./results404.json"))
    trials=self_test()
    with fetch() as archive:
        meta,signs,x,stats=collect(archive)
        payload=json.loads(json.dumps(proof(meta,signs,x,stats)))
        require(all(base[k]==v for k,v in payload.items()), "original seal")
        raw=grades(table(archive,'test',KEY+[GRADE]).filter(pl.col("OrgId")%5==0))
        repeated = evaluate(meta,signs,x,raw)
        require(json.loads(json.dumps(repeated))==prior, "original results")
        methods=analyze(meta,signs,x[0],raw)
    for name in NAMES:
        require(methods[name]['evidence']['tp_bp_pairs']==
                prior['ambiguity']['held'][name]['disjoint_pairs'],"pair bound")
    out=dict(verified=base['forecasts'], comparisons=trials, methods=methods)
    if (HERE/OUT).exists():
        require(json.loads((HERE/OUT).read_bytes())==out,"changed result")
    else:
        save(OUT,out)
    print({k:[u['cert_upper'] for u in g.values()] for k,g in methods.items()})


if __name__=="__main__":
    if sys.argv[1:]==["--test"]:
        print(self_test())
    else:
        require(sys.argv[1:]==["--reconstruct"],"specify --test or --reconstruct")
        run()
