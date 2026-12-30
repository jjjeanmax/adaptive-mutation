"""Only after a seal. Determine outcomes from the receiver's actual writes."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys
from statistics import median
from secrets import randbits

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from handoff373 import build, CASES, MODES, SCENARIOS, TIMEOUT, require, checksum


def summary(series):
    return dict(n=len(series),median=median(series),max=max(series),
                p95=sorted(series)[(len(series)*95+99)//100-1])


def interpret(block,scenario,record):
    doc,other,x,y,z,k,v,w = block
    approved = {(doc,1,z if scenario=="substitute" else x), (other,1,y)}
    inbox,links,copies = record
    actual = {tuple(row[:3]) for row in inbox}
    require(len(inbox)==len(actual) and all(t[3]==w for t in inbox if t[0]==other),"inbox")
    values = {t[3] for t in inbox if t[0]==doc}
    require(len(values)==1 and values <= {k,v} and w not in (k,v), "wrong values")
    op = "q3" if values=={k} else "q5"
    require(not (links and copies), "double result")
    if links:
        require(links==[(k,other)] and op=="q3", "wrong query")
    if copies:
        require(copies==[(v,)] and op=="q5", "wrong record")
    return actual!=approved, op, "q3" if links else "q5" if copies else "q0"


def score(rows, reference, n):
    counts, checks = defaultdict(lambda:defaultdict(Counter)), Counter()
    pairs = defaultdict(dict)
    costs = defaultdict(list)
    for (watch,control),data in zip(rows,reference,strict=True):
        i,mode,kind,scenario,side,first,block,ref,live = data
        delay = 2*(block[5]%2)
        require(ref==live,"control result changed")
        wrong, op, q = interpret(block,scenario,live)
        require((op=="q3")== (kind=="search") and (q!="q0")==side, "unconfirmed trial")
        require(wrong==(scenario in ("swap","late","extra")), "receiver mismatch")
        t,own,compute,guard,prior,status,reason,fingerprint = watch
        require(0<compute<=t<own and control>0, "clock")
        require(prior==["q0"] and guard in (prior,["q0",op])
                and reason in ("consistent_at_cut","unresolved_or_inconsistent"),"wrong trace")
        checks[i,mode,kind,scenario,side]+=1
        strict = t<min(own,control,TIMEOUT)
        if scenario in CASES:
            pairs[i, mode, kind, scenario][side] = (fingerprint,guard,prior,status)
        batches = ("all",mode,scenario,"ms"+str(delay),q,"first"+str(first),
                   mode+"/"+scenario,mode+"/"+q,mode+"/"+q+"/ms"+str(delay),
                   mode+"/ms"+str(delay))
        for label in ("all","ms"+str(delay)):
            for name,v in (("ready",t),("control",control),("own",own),("decide",compute)):
                costs[label+"/"+name].append(v)
        arms = dict(legacy=prior,guard=guard,cautious=["q0",op],
                    literal=([op] if status["pairs"]=="mismatch" else
                             ["q0"] if status["pairs"]=="match" else ["q0",op]))
        for target in batches:
            group = counts[target]
            for arm,answer in arms.items():
                hit = answer==[q]
                group[arm].update(n=1,exact=int(hit),excluded=int(q not in answer),
                                  ambiguous=int(len(answer)>1),in_time=int(hit and t<TIMEOUT),
                                  strict=int(hit and strict))
            for arm in ("pairs","count","marginal"):
                flag,unknown = status[arm]=="mismatch",status[arm]=="unknown"
                group[arm].update(n=1,outside=int(wrong),detected=int(wrong and flag),
                                  early=int(wrong and flag and strict),unknown=int(unknown),
                                  missed=int(wrong and not unknown and not flag),
                                  false=int(not wrong and flag))
            group["evidence"].update(n=1,strict=int(strict),current=int(t<TIMEOUT),
                needs_match=int(status["need"]=="match"),confirmed=int(reason=="consistent_at_cut"))
    require(len(checks)==n*60 and len(pairs)==n*24 and set(checks.values())=={1}, "coverage")
    require(set(checks)=={(i,m,k,s,b) for i,m,k,(s,b) in
                        product(range(n),MODES,("search","copy"),SCENARIOS)}, "factorial")
    require(all(x[False]==x[True] for x in pairs.values()), "prefix difference")
    return dict(paired_equal=len(pairs),counts=counts,
                timing={k:summary(v) for k,v in costs.items()})


def run():
    smoke = sys.argv[1:]==["--smoke"]
    require(smoke or sys.argv[1:]==[], "arguments")
    n = 2 if smoke else 24
    sealpath,output = HERE/"seal373.json", HERE/"results373.json"
    if not smoke:
        require(not sealpath.exists() and not output.exists(), "preserve existing run")
    seed = 113 if smoke else randbits(96)
    rows, reference = build(n,seed)
    if not smoke:
        from channel368 import commit
        seal = commit(rows,dict(seed=str(seed),reference=checksum(reference)),"seal373.json")
        require(seal["reference"]==checksum(reference),"reference changed")
    result = score(rows,reference,n)
    if not smoke:
        with output.open("x", encoding="utf8",newline="\n") as f:
            json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=2)
            f.write("\n")
    print(result["paired_equal"],result["counts"]["all"]["guard"])


if __name__=="__main__":
    run()
