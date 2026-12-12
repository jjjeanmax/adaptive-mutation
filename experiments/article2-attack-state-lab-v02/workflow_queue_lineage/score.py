"""Verify physical online estimates, timing and independent client outcome strata."""
from collections import Counter, defaultdict
import gzip
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from workflow_queue_v2 import stream
from method import Session
from workload import CODES,GROUPS,HORIZON,MODES,MS,PERIOD,phase,schedule

TICKS=tuple(range(PERIOD,HORIZON+1,PERIOD))


def check(ok,message):
    if not ok:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def known(intervals,t):
    if any(b<=t<c for a,b,c,d in intervals):return 1
    if any(a<=t<d for a,b,c,d in intervals):return None
    return 0


def summarize(values):
    if not values:return {"n":0}
    return dict(n=len(values),median_ns=statistics.median(values),p95_ns=sorted(values)[math.ceil(.95*len(values))-1],
                max_ns=max(values))


def verify_points(d,m):
    actual={}
    for arr,a,mode,t,emit,A,B,why in d["events"]:
        check((a,mode,t) not in actual and t<=emit<=arr and mode in MODES and a in (0,1),"delivery mismatch")
        actual[a,mode,t]=([A,B],why,arr-t)
    check(len(actual)==2*len(MODES)*len(TICKS),"incomplete decision schedule")
    for a in range(2):
        bound=("replay",d["group"],d["sid"][a],"same-clock","CLOCK_MONOTONIC",a+1,1,0)
        q2=stream.Issuance(m.model,m.policy,bound)
        q3=Session(d["sid"][a],d["epoch"][a])
        serial=0; prior=None
        packets=[r for r in d["reads"] if r[1]==a]
        idx=0
        def q2_check(row):
            if row["tick_ns"]<=HORIZON:
                pt,reason,_=actual[a,"q2",row["tick_ns"]]
                check(pt==[row["point"][k] for k in CODES] and reason==(row["reason"] or "fresh_queue"),"q2 replay")
        last=-1
        for t in TICKS:
            while idx<len(packets) and packets[idx][4]<t:
                typ,_,rev,stamp,when,slot,items=packets[idx];idx+=1
                check(last<=stamp<=when and typ in ("poll","change"),"source ordering")
                last=stamp
                # The public W-Q2 projection counts pages by code and max per live opaque request.
                strata={c:[n for k,x,n in items if k==c] for c in CODES}
                if typ=="poll":
                    serial+=int(prior is not None and prior+1!=slot)
                    prior=slot
                serial+=1
                feat={c.lower():sum(ns) for c,ns in strata.items()}
                feat.update({c.lower()+"_depth":max(ns,default=0) for c,ns in strata.items()})
                args=dict(slot=serial,ok=True,lower_ns=stamp,received_ns=stamp,**feat)
                q2.receive(bound,args,when,q2_check)
                q3.receive(d["sid"][a],d["epoch"][a],rev,stamp,when,items)
            q2.advance(t,q2_check)
            answer=q3.decide(t)
            pt,basis,_=actual[a,"q3",t]
            check(pt==[answer["point"][c] for c in CODES] and basis==answer["basis"],"q3 replay")
    return actual


def compute(folder):
    reg=HERE/"registration.json"
    for fn,pin in json.loads(reg.read_bytes())["files"].items():check(digest(HERE/fn)==pin,"source pin")
    q=HERE.parent/"workflow_queue_v2/measured"
    m=stream.runtime.load_model(q/"wq2-model.json",stream.MODEL_SHA,q/"wq2-policy.json",stream.POLICY_SHA)
    counts=defaultdict(Counter); edges=defaultdict(Counter); lags=defaultdict(list)
    states=defaultdict(Counter); times=defaultdict(list); pairs=defaultdict(Counter)
    notices=Counter(); scenarios=defaultdict(Counter); basis=defaultdict(Counter)
    sessions=set();pins={}
    for g in range(GROUPS):
        path=folder/f"g{g:02d}.json.gz";pins[path.name]=digest(path)
        with gzip.open(path,"rb") as f:d=json.load(f)
        check(d["group"]==g and d["registration_sha256"]==digest(reg),"wrong group")
        check(len(set(d["sid"]))==2 and not sessions.intersection(d["sid"]),"reused identity")
        sessions.update(d["sid"])
        physical=verify_points(d,m)
        for a in (0,1):
            roster=sorted((c,len(delays),off) for off,c,delays in schedule(g,a))
            seen=sorted((r[1],r[2],r[3]) for r in d["calls"] if r[0]==a)
            check(roster==seen and all(0<r[4]<=r[5]<=r[6]<=r[7]<HORIZON for r in d["calls"] if r[0]==a),"caller evidence")
            check(d["emitted"][a]==sum(r[0]=="change" and r[1]==a for r in d["reads"])==d["foreign_rejected"][1-a],"routing mismatch")
            for name in ("emitted","suppressed","foreign_rejected"):notices[name]+=d[name][a]
            for mode in MODES:
                times[mode].extend(physical[a,mode,t][2] for t in TICKS)
            for ci,c in enumerate(CODES):
                allcalls=[r for r in d["calls"] if r[0]==a and r[1]==c]
                iv=sorted(r[4:] for r in allcalls if r[2]==3)
                for t in TICKS:
                    y=known(iv,t)
                    strata=["all",phase(t)]+(["available"] if phase(t)!="silence" else [])
                    case=tuple(sorted(r[2] for r in allcalls if r[5]<=t<r[6]))
                    pt={}
                    for mode in MODES:
                        z,reason,_=physical[a,mode,t]
                        pt[mode]=z[ci]
                        metric="unknown" if y is None else {(1,1):"TP",(1,0):"FN",(0,1):"FP",(0,0):"TN"}[y,z[ci]]
                        for label in strata:
                            counts[mode,c,label][metric]+=1
                            basis[mode,c,label][reason[c] if mode=="q3" else reason]+=1
                            scenarios[mode,c,label,",".join(map(str,case)) or "empty"][metric]+=1
                    if y is not None:
                        for label in strata:
                            pairs[c,label]["corrected" if pt["q2"]!=y and pt["q3"]==y else
                                           "worsened" if pt["q2"]==y and pt["q3"]!=y else "unchanged"]+=1
                for mode in MODES:
                    so=states[mode,c]
                    so["positive" if iv else "negative"]+=1
                    if iv:so["known_active_ever_detected"]+=int(any(known(iv,t)==1 and physical[a,mode,t][0][ci] for t in TICKS))
                    else:so["whole_negative_ever_positive"]+=int(any(physical[a,mode,t][0][ci] for t in TICKS))
                    for i,(lo,hi,end,upper_end) in enumerate(iv):
                        nx=iv[i+1][0] if i+1<len(iv) else HORIZON+1
                        for kind,start,stop,want in (("entry",hi,end,1),("exit",upper_end,nx,0)):
                            ticks=[t for t in TICKS if start<=t<stop and known(iv,t)==want]
                            for label in ["all",phase(start)]+(["available"] if phase(start)!="silence" else []):
                                bounds=edges[mode,c,label]
                                if ticks:
                                    bounds[kind+"_opportunity"]+=1
                                    bounds[kind+"_first_error"]+=int(physical[a,mode,ticks[0]][0][ci]!=want)
                                    first=next((t for t in ticks if physical[a,mode,t][0][ci]==want),None)
                                    if first is None:bounds[kind+"_never_found"]+=1
                                    else:lags[mode,c,label,kind].append(first-start)
                                else:bounds[kind+"_unscorable"]+=1
    keydict=lambda d:{"/".join(key):dict(values) for key,values in sorted(d.items())}
    return dict(groups=GROUPS,sessions=len(sessions),registered_ticks_per_arm=len(sessions)*len(TICKS),
                call_roster_verified=True,source=notices,input_sha256=pins,registration_sha256=digest(reg),
                tick_confusion=keydict(counts),paired=keydict(pairs),boundaries=keydict(edges),sessions_by_code=keydict(states),
                decision_basis=keydict(basis),tick_confusion_by_concurrent_call_page_counts=keydict(scenarios),
                lag_to_correct_ns={"/".join(k):summarize(v) for k,v in sorted(lags.items())},
                local_receiver_delivery_ns={k:{**summarize(v),"late_over_15ms":sum(i>PERIOD for i in v)} for k,v in times.items()})


if __name__=="__main__":
    folder=HERE/"measured";report=compute(folder);dest=folder/"result.json"
    if sys.argv[1:]==["--save"]:
        with dest.open("x",encoding="utf-8",newline="\n") as f:
            json.dump(report,f,indent=2,sort_keys=True);f.write("\n")
    else:check(json.loads(dest.read_bytes())==report,"report differs")
    print(json.dumps({k:report[k] for k in ("groups","sessions","registered_ticks_per_arm","sessions_by_code","source","local_receiver_delivery_ns")},sort_keys=True))
