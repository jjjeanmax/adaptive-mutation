"""Reconstruct choices by evaluating every possible integer input, without a clock.

This verifies the counts independently of the observer, but cannot reproduce
a timing measurement or reconstruct the recorded row digests from aggregates.
"""
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path
import sys
import json

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture377 import plan, digest, check
from fast377 import cases
from slots377 import tasks


def read(name):
    return json.loads((HERE/name).read_text("utf8"))


def replay(lines,args,z,role):
    # Enumerate admissible worlds rather than reproducing the extrema algorithm.
    def select(v):
        seq=[a*v+b for a,b in lines]
        return 2 if args[seq.index(max(seq))][1] in (35,63) else 1
    group=next(g for g in ((-6,-5),(-4,-3,-2),(-1,0,1),(2,3,4),(5,6)) if z in g)
    return int(role)*select(z),{role*select(v) for v in group},select(z)


def validate(series):
    a=read("results377"+series+".json")
    seal=read("seal377"+series+".json")
    records={"":plan,"b":cases,"c":tasks}[series]()
    check(digest(records)==seal["plan"] and seal==a["seal"] and len(records)==seal["n"],"plan")
    groups=a["by"]
    local=defaultdict(Counter)
    for record in records:
        impl,_,ls,args,z,*extra=record
        if series:
            role,mode,_=extra
            if mode=="revision":
                other={19:35,35:19,57:63,63:57}
                args=tuple((a,other[b]) for a,b in args)
            if mode=="coefficient":
                ls=(ls[3],ls[1],ls[2],ls[0])
            if mode=="sensor":
                z=z+6 if z<=0 else z-7
            truth,choices,kind=replay(ls,args,z,role)
            q="q"+str(truth)
            keys=[mode,mode+"/"+q,mode+"/"+impl+"/"+q]
            if mode=="unknown":
                choices={0,kind}
        else:
            _,role,action,pause,_=extra
            truth,choices,kind=replay(ls,args,z,role)
            q="q"+str(truth)
            keys=["all",q,impl,str(pause),action,impl+"/"+q,str(pause)+"/"+q,
                  action+"/"+q,impl+"/"+str(pause)+"/"+q]
        for group in keys:
            local[group].update(n=1,exact=int(choices=={truth}),excluded=int(truth not in choices))
    variants={"":("main",),"b":("full","table"),"c":("cells","slots")}[series]
    for k,node in groups.items():
        for arm in variants:
            v=node[arm]
            if k in local:
                check(all(v[label]==count for label,count in local[k].items()),"oracle "+k)
            check(v["n"]>=v["exact"]>=v["strict"]>=0 and v["excluded"]==0,"outcome")
            if "own" in v:
                check(v["strict"]<=v["own"]<=v["exact"],"local")
            if series:
                at="strict_plus_prep" if series=="b" else "strict_with_change"
                check(v["strict"]>=v[at]>=v["strict_cold"]>=0,"preparation")
        if k in local and (k=="all" or k in ("stable","revision","coefficient","sensor","unknown")):
            for arm in variants:
                for label in groups[k][arm]:
                    check(sum(groups[("" if not series else k+"/")+"q"+str(j)][arm][label]
                              for j in range(3))==groups[k][arm][label],"phase partition")
    check(local.keys()<=groups.keys(),"missing cells")
    if not series:
        check(a["totals"]["pairs"]==1152 and a["totals"]["split_unknown"]==0 and
              groups["all"]["no_role"]["uncertain"]==2304,"role controls")
    print("377"+series,len(records),len(local),
          datetime.fromtimestamp(seal["start"],timezone(timedelta(hours=3))).isoformat())


if __name__=="__main__":
    for series in ("","b","c"):
        validate(series)
