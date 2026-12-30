"""Paired, zero-delay, local comparison benchmark. No live targets or network."""
from collections import defaultdict, Counter
from pathlib import Path
from random import Random
import json
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture377 import POLICY, plan, comparison, digest, check, git, CLOCK
from workflow_phase_review.task_selection_fast import FirstUse, Table, Program

CELLS=((-6,-5),(-4,-2),(-1,1),(2,4),(5,6))
MODES=("stable","revision","unknown","sensor")


def project(kind,ctx):
    return 1 if ctx==0 else kind if ctx==1 else 1|kind


def cases():
    g=Random(377107)
    tasks=[]
    for spec in plan():
        impl,b,lines,args,z,centre,role,action,pause,_=spec
        if action!="retain" or pause:
            continue
        for mode in MODES:
            arms=[0,1,2]
            g.shuffle(arms)
            tasks.append((impl,b,lines,args,z,role,mode,arms))
    g.shuffle(tasks)
    check(len(tasks)==1536,"plan")
    return tasks


def collect():
    records=[]
    for impl,_,lines,args,z,role,mode,arms in cases():
        register=CLOCK()
        program=Program(POLICY,lines,args,CELLS)
        if mode=="revision":
            # Pair up the same two object IDs with the other argument domain.
            switch={19:35,35:19,57:63,63:57}
            active=Program(POLICY,lines,tuple((a,switch[b]) for a,b in args),CELLS)
        else:
            active=program
        registration=CLOCK()-register
        value=z if mode!="sensor" else (z+6+6)%13-6
        ctx=role if mode!="unknown" else None
        start=CLOCK()
        table=Table(program)
        prep=CLOCK()-start
        packet={}
        for arm in arms:
            key=object()
            target=FirstUse(key,table if arm==2 else None) if arm else None
            before=CLOCK()
            # Same measurement operation on all arms. The selector receives
            # raw value, the observer sees only the registered cell.
            cell=(value+7)//3
            if arm:
                target.submit(key,active,cell,ctx)
                after=CLOCK()-before
            else:
                after=None
            entries,picked=comparison(impl,active.lines,active.arguments,value)
            item=entries[picked]
            moment=CLOCK()-before
            state={item[1]:item[2]}
            packet[arm]=(None if not arm else target.mask,after,moment,picked,tuple(state.items()))
        stale=project(table.masks[(z+7)//3],ctx)
        records.append((packet,prep,stale,value,active.arguments,registration))
    return records


def evaluate(records):
    from score377 import metrics
    by=defaultdict(lambda:defaultdict(Counter))
    clocks=defaultdict(list)
    for spec,(packet,prep,stale,value,args,registration) in zip(cases(),records,strict=True):
        impl,b,lines,old,z,role,mode,arms=spec
        expected=[a*value+d for a,d in lines]
        picked=expected.index(max(expected))
        pair=args[picked]
        for arm in (0,1,2):
            check(packet[arm][3:]==(picked,((pair,1),)),"changed outcome")
        check(packet[1][0]==packet[2][0],"mask disagreement")
        check(CELLS[(value+7)//3][0]<=value<=CELLS[(value+7)//3][1],"observer cell")
        truth=0 if role==0 else 1 if pair[1] in (19,57) else 2
        q="q"+str(truth)
        control=packet[0][2]
        labels=(mode,mode+"/"+q,mode+"/"+impl,mode+"/"+impl+"/"+q,
                mode+"/rank"+str(arms.index(2)),mode+("/obs-first" if arms.index(2)<arms.index(0)
                                                       else "/control-first"))
        clocks[mode+"/control"].append(control)
        clocks[mode+"/registration"].append(registration)
        clocks[mode+"/prepare"].append(prep)
        for arm,name in ((1,"full"),(2,"table")):
            mask,cost,own=packet[arm][:3]
            check(mask&(1<<truth) and 0<=cost<=own,"wrong mask or invalid clock")
            good=mask==1<<truth
            room=min(control,own,250_000_000)
            clocks[mode+"/"+name].append(cost)
            for tag in labels:
                by[tag][name].update(n=1,exact=int(good),uncertain=int(not good),excluded=0,
                    strict=int(good and cost<room),own=int(good and cost<min(own,250_000_000)),
                    strict_plus_prep=int(good and cost+(prep if arm==2 else 0)<room),
                    strict_cold=int(good and cost+registration+(prep if arm==2 else 0)<room))
        for tag in labels:
            by[tag]["stale"].update(n=1,exact=int(stale==1<<truth),
                                   excluded=int(not stale&(1<<truth)))
    return dict(by=by,times={k:metrics(v) for k,v in clocks.items()})


def main():
    out=HERE/"results377b.json"
    seal=HERE/"seal377b.json"
    check(not out.exists() and not seal.exists(),"retain original")
    begin=time.time()
    records=collect()
    end=time.time()
    proof=dict(program=git("rev-parse","HEAD").decode(),plan=digest(cases()),
               observations=digest(records),n=len(records),start=begin,end=end)
    print(json.dumps(proof),flush=True)
    import subprocess
    for _ in range(1800):
        if seal.exists():
            s=subprocess.run(["git","show","HEAD:./seal377b.json"],cwd=HERE,capture_output=True)
            if s.returncode==0 and json.loads(s.stdout)==proof:
                break
        time.sleep(1)
    else:
        raise TimeoutError("seal not committed")
    check(digest(records)==proof["observations"],"record change")
    result=dict(seal=proof,**evaluate(records))
    with out.open("x",encoding="utf8",newline="\n") as f:
        json.dump(result,f,sort_keys=True,indent=2,allow_nan=False)
        f.write("\n")
    print(result["by"]["stable"])


if __name__=="__main__":
    main()
