"""Paired, isolated, integer work. No service access and no logged raw selections."""
import json
from pathlib import Path
from random import Random
import sys
import time

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/"experiments"/"article2-attack-state-lab-v02"
sys.path[:0]=[str(HERE),str(LAB)]
from workflow_phase_review.task_replay import TaskPhaseObserver
from workflow_phase_review.task_selection import Comparison, SelectionPolicy, infer, project, PHASES
from capture374 import check, digest, git

CLOCK=time.perf_counter_ns
OBJECTS=frozenset((19,24,46,57,72))
ACCESS=frozenset((15,35,47,63))
POLICY=SelectionPolicy("comparison",250_000_000,OBJECTS,ACCESS)
ROLES=("benign_exclusive_task","incident_exclusive_task")
REGISTRY={"assignment":dict(kinds=list(ROLES),max_age_ns=250_000_000)}
CASES=("retain","replace","cancel")


def plan():
    rng=Random(377394)
    work=[]
    for impl in ("scan","sort"):
        for block in range(96):
            coeffs=tuple((rng.randint(-5,5),rng.randint(-16,16)) for i in range(4))
            arguments=[(72,19),(72,57),(72,35),(72,63)]
            rng.shuffle(arguments)
            # Round to cells centered on multiples of three. Endpoints are not
            # computed as the secret z +/- 1, which would disclose z.
            z=rng.randint(-6,6)
            centre=3*((z+1)//3)
            for role in (0,1):
                for outcome in CASES:
                    for pause in (0,3):
                        work.append((impl,block,coeffs,tuple(arguments),z,centre,role,
                                     outcome,pause,bool(rng.randrange(2))))
    rng.shuffle(work)
    return work


def comparison(impl,lines,args,z):
    # Both application implementations actually build all four provisional
    # entries before picking one. Payloads are intentionally equal.
    if impl=="scan":
        rows=[]
        best=None
        for i,((a,b),pair) in enumerate(zip(lines,args,strict=True)):
            value=b+a*z
            entry=(value,pair,1)
            rows.append(entry)
            if best is None or value>rows[best][0]:
                best=i
    else:
        rows=[(a*z+b,(x,y),1) for (a,b),(x,y) in zip(lines,args,strict=True)]
        best=sorted(range(len(rows)),key=lambda i:-rows[i][0])[0]
    return tuple(rows),best


def prebind(key,role):
    # No old work on the same actor is ingested. Context is given to one arm.
    obs=TaskPhaseObserver(key,REGISTRY,selection_policy=POLICY)
    stamp=CLOCK()
    obs.receive("assignment-fact","assignment",
                dict(binding=key[:5],task_id=key[5],source_id="assignment",
                     kind=ROLES[role],asof_ns=stamp),stamp)
    return obs


def job(spec,key,observe):
    impl,_,lines,args,z,centre,role,outcome,pause,_=spec
    obs=prebind(key,role) if observe else None
    relations={}
    reviews={}
    start=CLOCK()
    rows,index=comparison(impl,lines,args,z)
    prepared=rows[index]
    cut=CLOCK()
    prediction=None
    if observe:
        frame=Comparison(key,"comparison","frame",cut,CLOCK(),lines,args,
                         max(-6,centre-1),min(6,centre+1))
        tick=CLOCK()
        answer=obs.decide(tick,selection=frame)
        issued=CLOCK()
        prediction=(tuple(answer["phases"]),tuple(answer["selection_prior"]),
                    answer["selection_mechanisms"],answer["selection_status"],
                    issued-start,issued-cut,tick-cut)
    # Both arms have the same planned earliest processing point, with
    # no extra wait for the observer in the control arm.
    due=cut+pause*1_000_000
    wait=due-CLOCK()
    if wait>0:
        time.sleep(wait/1_000_000_000)
    first=CLOCK()
    if outcome=="replace":
        ix=next(i for i,item in enumerate(rows)
                if (item[1][1] in ACCESS)!=(prepared[1][1] in ACCESS))
        prepared=rows[ix]
    if outcome!="cancel":
        _,pair,units=prepared
        sink=relations if pair[1] in OBJECTS else reviews
        sink[pair]=sink.get(pair,0)+units
    result=(tuple(relations.items()),tuple(reviews.items()))
    return prediction,(rows,index,rows[index],result),first-start


def run():
    data=plan()
    estimates=[]
    audit=[]
    for j,spec in enumerate(data):
        key=("local","sid","epoch","scope","monotonic",str(j))
        arms=(True,False) if spec[-1] else (False,True)
        values={v:job(spec,key,v) for v in arms}
        answer,actual,gap=values[True]
        _,control,baseline=values[False]
        estimates.append((answer,gap,baseline))
        audit.append((actual,control))
    return data,estimates,audit


def alternatives(data,estimates):
    aux=[]
    for j,(spec,(answer,_,_)) in enumerate(zip(data,estimates,strict=True)):
        _,_,lines,args,z,centre,role,_,_,_=spec
        # These counts never enter the timing of the primary estimate.
        def seen(lo,hi,separate=False):
            return infer(Comparison((),"comparison","x",0,0,lines,args,lo,hi),
                         POLICY,separate=separate)
        lo,hi=max(-6,centre-1),min(6,centre+1)
        kinds=seen(lo,hi)
        prior=answer[1]
        hold=(answer[3]=="observed")
        check(not hold or answer[2]==kinds,"main comparison differs")
        check(not hold or answer[0]==tuple(project(prior,kinds)),"projection differs")
        def mapped(k):
            return tuple(project(prior,k)) if hold else prior
        aux.append(dict(independent=mapped(seen(lo,hi,True)),exact_input=mapped(seen(z,z)),
                        broad=mapped(seen(-6,6)),masked=prior if j%4==0 else answer[0],
                        no_frame=prior,no_role=tuple(project(PHASES,kinds)) if hold else PHASES,
                        inverted=tuple(project(("q0",) if role else PHASES[1:],kinds))
                        if hold else PHASES,
                        first=mapped((2 if args[0][1] in ACCESS else 1,)),
                        always_1=mapped((1,)),always_2=mapped((2,))))
    return aux


def main():
    out=HERE/"results377.json"
    sealfile=HERE/"seal377.json"
    check(not out.exists() and not sealfile.exists(),"keep original")
    begin=time.time()
    data,estimates,audit=run()
    end=time.time()
    aux=alternatives(data,estimates)
    proof=dict(program=git("rev-parse","HEAD").decode(),n=len(data),plan=digest(data),
               predictions=digest([estimates,aux]),outcomes=digest(audit),start=begin,end=end)
    print(json.dumps(proof),flush=True)
    import subprocess
    for _ in range(1800):
        if sealfile.exists():
            s=subprocess.run(["git","show","HEAD:./seal377.json"],cwd=HERE,capture_output=True)
            if s.returncode==0 and json.loads(s.stdout)==proof:
                break
        time.sleep(1)
    else:
        raise TimeoutError("seal not committed")
    check(digest(data)==proof["plan"] and digest([estimates,aux])==proof["predictions"]
          and digest(audit)==proof["outcomes"],"changed inputs")
    from score377 import score
    result=dict(seal=proof,**score(data,estimates,audit,aux))
    with out.open("x",encoding="utf8",newline="\n") as f:
        json.dump(result,f,sort_keys=True,indent=2,allow_nan=False)
        f.write("\n")
    print(result["by"]["all"]["main"])


if __name__=="__main__":
    check(len(sys.argv)==1,"no flags")
    main()
