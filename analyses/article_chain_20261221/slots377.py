"""Local, paired, zero wait experiment. No external actions."""
from collections import Counter, defaultdict
from pathlib import Path
import json
from random import Random
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from fast377 import cases, CELLS, FirstUse, Table, Program
from capture377 import POLICY, comparison, digest, check, git, CLOCK
from workflow_phase_review.task_selection_slots import Ranking, Arguments, Roster, Resolve


def tasks():
    rng=Random(377903)
    rows=[]
    for impl,b,lines,args,z,role,m,_ in cases():
        if m!="stable":
            continue
        for mode in ("stable","revision","coefficient"):
            order=[0,1,2]
            rng.shuffle(order)
            rows.append((impl,b,lines,args,z,role,mode,order))
    rng.shuffle(rows)
    check(len(rows)==1152,"coverage")
    return rows


def collect():
    records=[]
    swap={19:35,35:19,57:63,63:57}
    for impl,_,lines,args,z,ctx,mode,order in tasks():
        next_args=tuple((a,swap[b]) for a,b in args) if mode=="revision" else args
        next_lines=((lines[-1],*lines[1:-1],lines[0]) if mode=="coefficient" else lines)
        # Registration and binding costs are measured separately from selection.
        begin=CLOCK()
        p=Program(POLICY,lines,args,CELLS)
        table=Table(p)
        prep=CLOCK()-begin
        begin=CLOCK()
        r=Ranking(lines,CELLS)
        a=Arguments(POLICY,args)
        t=Roster(r)
        setup=CLOCK()-begin
        begin=CLOCK()
        active=Program(POLICY,next_lines,next_args,CELLS) if mode!="stable" else p
        refresh=(CLOCK()-begin) if mode!="stable" else 0
        begin=CLOCK()
        rr=Ranking(next_lines,CELLS) if mode=="coefficient" else r
        aa=Arguments(POLICY,next_args) if mode=="revision" else a
        update=(CLOCK()-begin) if mode!="stable" else 0
        packet={}
        for arm in order:
            k=object()
            if arm==1:
                out=FirstUse(k,table)
            elif arm==2:
                out=Resolve(k,t)
            # Selecting which verified immutable program is active precedes
            # this clock. Cost of registering an unannounced replacement is
            # added back conservatively in the additional cold-start scores.
            start=CLOCK()
            cell=(z+7)//3
            if arm==1:
                out.submit(k,active,cell,ctx)
            elif arm==2:
                out.submit(k,rr,aa,cell,ctx)
            elapsed=CLOCK()-start if arm else None
            rows,winner=comparison(impl,next_lines,next_args,z)
            current=rows[winner]
            due=CLOCK()-start
            result={current[1]:current[2]}
            packet[arm]=(out.mask if arm else None,elapsed,due,winner,tuple(result.items()))
        records.append((packet,(prep,setup),(refresh,update),next_lines,next_args))
    return records


def score(records):
    from score377 import metrics
    by=defaultdict(lambda:defaultdict(Counter))
    clocks=defaultdict(list)
    for spec,(packet,preps,extra,ls,args) in zip(tasks(),records,strict=True):
        impl,b,lines,old,z,role,mode,order=spec
        check((mode=="revision")==bool(args!=old),"argument change")
        check(ls==(lines if mode!="coefficient" else (lines[3],lines[1],lines[2],lines[0])),
              "score revision")
        def best(v):
            scores=[i*v+j for i,j in ls]
            return scores.index(max(scores))
        def kind(j):
            return 1 if args[j][1] in (19,57) else 2
        w=best(z)
        q=kind(w) if role else 0
        key="q"+str(q)
        lo,hi=next((lo,hi) for lo,hi in CELLS if lo<=z<=hi)
        kinds=sum(1<<j for j in {kind(best(v)) for v in range(lo,hi+1)})
        expected=kinds if role else 1
        check(all(val[3:]==(w,((args[w],1),)) for val in packet.values()),"receiver")
        labels=(mode,mode+"/"+key,mode+"/"+impl+"/"+key,mode+"/rank"+str(order.index(2)))
        ctl=packet[0][2]
        clocks[mode+"/control"].append(ctl)
        for arm,name in ((1,"cells"),(2,"slots")):
            mask,cost,own=packet[arm][:3]
            setup,change=preps[arm-1],extra[arm-1]
            check(mask==expected and mask&(1<<q) and 0<=cost<=own,"oracle check")
            room=min(250_000_000,ctl,own)
            good=mask==1<<q
            for tag in labels:
                by[tag][name].update(n=1,exact=int(good),strict=int(good and cost<room),
                    strict_with_change=int(good and cost+change<room),
                    strict_cold=int(good and cost+change+setup<room),
                    excluded=int(not mask&(1<<q)),without_context=int((1|kinds)==1<<q))
            for metric,v in (("cost",cost),("setup",setup),("change",change)):
                clocks[mode+"/"+name+"/"+metric].append(v)
    return dict(by=by,times={k:metrics(v) for k,v in clocks.items()})


def main():
    out=HERE/"results377c.json"
    seal=HERE/"seal377c.json"
    check(not out.exists() and not seal.exists(),"retain original")
    begin=time.time()
    records=collect()
    end=time.time()
    proof=dict(program=git("rev-parse","HEAD").decode(),plan=digest(tasks()),
               observations=digest(records),n=len(records),start=begin,end=end)
    print(json.dumps(proof),flush=True)
    import subprocess
    for _ in range(1800):
        if seal.exists():
            s=subprocess.run(["git","show","HEAD:./seal377c.json"],cwd=HERE,capture_output=True)
            if s.returncode==0 and json.loads(s.stdout)==proof:
                break
        time.sleep(1)
    else:
        raise TimeoutError("seal not committed")
    check(digest(records)==proof["observations"],"record change")
    result=dict(seal=proof,**score(records))
    with out.open("x",encoding="utf8",newline="\n") as f:
        json.dump(result,f,sort_keys=True,indent=2,allow_nan=False)
        f.write("\n")
    print(result["by"]["revision"])


if __name__=="__main__":
    main()
