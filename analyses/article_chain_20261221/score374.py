"""Evaluate the frozen, binary external-alert experiment. Never infer task labels."""
from collections import Counter, defaultdict
from fractions import Fraction
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture374 import FEATURES, check, collect, stamp, key


def maximum(groups,target,budget):
    # A decision applies to a whole feature cell. There is no fractional selection.
    base = sum(g[target] for g in groups if g[1-target]==0)
    dp = [0]*(budget+1)
    for g in groups:
        gain,cost = g[target],g[1-target]
        if gain and cost and cost<=budget:
            for j in range(budget,cost-1,-1):
                dp[j]=max(dp[j],dp[j-cost]+gain)
    return base+dp[-1]


def bounds(x,y,cols):
    packed = defaultdict(lambda:[0,0])
    for r,v in zip(x,y,strict=True):
        packed[key(r,cols)][v]+=1
    groups = list(packed.values())
    counts = Counter(y)
    return dict(cells=len(groups),mixed=sum(min(g)>0 for g in groups),
                mixed_rows=sum(sum(g) for g in groups if min(g)>0),
                disjoint_pairs=sum(min(g) for g in groups),
                forced_max=sum(max(g) for g in groups),
                positive_max=maximum(groups,1,counts[0]//20),
                negative_max=maximum(groups,0,counts[1]//20))


def rank(groups,pred,name):
    n = ties = wins = mixed = pairs = 0
    for ids in groups.values():
        if not all(ids):
            continue
        mixed+=1
        counts = [Counter(Fraction(*pred[i][name]) for i in part) for part in ids]
        pairs+=min(map(len,ids))
        for a,b in product(counts[0],counts[1]):
            size = counts[0][a]*counts[1][b]
            n+=size
            ties+=(a==b)*size
            wins+=(b>a)*size
    return dict(groups=mixed,all_pairs=n,nonoverlap=pairs,wins=wins,ties=ties,
                losses=n-wins-ties,score=(wins+ties/2)/n if n else None)


def measures(x,y,pred,name):
    scores = defaultdict(list)
    bins = [[0,0,0.] for _ in range(10)]
    hits = [{"n":0,"forced":0,"exact":0,"excluded":0,"ambiguous":0} for _ in (0,1)]
    for row,truth,est in zip(x,y,pred,strict=True):
        a,b = est[name]
        check(0<a<b,"invalid p")
        p = a/b
        g = hits[truth]
        g["n"]+=1
        g["forced"]+=int((2*a>=b)==truth)
        single = a*20<=b or a*20>=19*b
        g["exact"]+=int(single and (a*20>=19*b)==truth)
        g["excluded"]+=int(single and (a*20>=19*b)!=truth)
        g["ambiguous"]+=int(not single)
        bin_ = bins[10*a//b]
        bin_[0]+=1
        bin_[1]+=truth
        bin_[2]+=p
        scores[row[4]].append((truth-p)**2)
    return dict(negative=hits[0],positive=hits[1],bins=bins,
                brier=sum(sum(s) for s in scores.values())/len(x),
                macro_brier=sum(sum(s)/len(s) for s in scores.values())/len(scores),
                ece=sum(abs(s-t) for _,s,t in bins)/len(x))


def evaluate(data,seal):
    x,y,meta,pred,sizes = data
    check(stamp(data,seal["program"])==seal,"not the sealed predictions")
    groups = defaultdict(lambda:[[],[]])
    for i,(r,t) in enumerate(zip(x,y,strict=True)):
        groups[key(r,(0,1,2,4,5))][t].append(i)
    out = {}
    for name in FEATURES:
        out[name] = dict(**measures(x,y,pred,name),comparison=rank(groups,pred,name))
    panels = {k:cols for k,cols in FEATURES.items() if k!="prior"}
    panels.update(M_rule=(0,1,2,4,5),R_rule=(0,1,2,3,4,5))
    return dict(seal=seal, metadata=meta, splits=sizes, models=out,
                bounds={k:bounds(x,y,cols) for k,cols in panels.items()})


def main():
    seal = json.loads((HERE/"seal374.json").read_text("utf8"))
    report = evaluate(collect(),seal)
    path = HERE/"results374.json"
    if sys.argv[1:]==["--verify"]:
        check(json.dumps(report,sort_keys=True)==json.dumps(
            json.loads(path.read_text("utf8")),sort_keys=True), "score differs")
        print("upstream object, predictions, counts and calibration match")
        return
    check(len(sys.argv)==1,"unknown flag")
    with path.open("x", encoding="utf8",newline="\n") as f:
        json.dump(report,f,indent=2,sort_keys=True)
        f.write("\n")
    print(report["bounds"]["M"],report["bounds"]["R"])


if __name__=="__main__":
    main()
