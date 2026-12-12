"""Reconcile prospective paired online measurements against independent caller brackets."""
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
from plan import CODES, FIELDS, GROUPS, HORIZON, MODES, MS, PERIOD, phase, plan

TICKS=tuple(range(PERIOD,HORIZON+1,PERIOD))


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def truth(intervals,t):
    if any(hi<=t<lo_end for _,hi,lo_end,_ in intervals):
        return 1
    if any(lo<=t<hi_end for lo,_,_,hi_end in intervals):
        return None
    return 0


def timing(ns):
    vals=sorted(ns)
    if not vals:
        return {"n":0}
    return dict(n=len(vals),median_ns=statistics.median(vals),p95_ns=vals[math.ceil(.95*len(vals))-1],max_ns=vals[-1])


def reconcile(data,model):
    pending=defaultdict(list)
    lastpoll=[None,None]
    serial=Counter()
    previous=-1
    for kind,a,seq,stamp,ingress,*values in data["reads"]:
        require(kind in ("change","poll") and a in (0,1) and 0<=stamp<=ingress and ingress>=previous,"receipt causal order")
        previous=ingress
        require(len(values)==4 and all(type(v) is int and v>=0 for v in values),"source fields")
        gap=kind=="poll" and lastpoll[a] is not None and seq!=lastpoll[a]+1
        if kind=="poll":
            lastpoll[a]=seq
        for mode in MODES if kind=="poll" else ("notify",):
            key=a,mode
            serial[key]+=1+int(gap)
            pending[key].append((ingress,dict(slot=serial[key],lower_ns=stamp,received_ns=stamp,ok=True,**dict(zip(FIELDS,values)))))
    outputs={}
    for external,a,mode,t,issued,pA,pB,reason,probA,probB in data["events"]:
        require((a,mode,t) not in outputs and t<=issued<=external and mode in MODES and a in (0,1),"delivery bounds or duplicate")
        outputs[a,mode,t]=([pA,pB],reason,[probA,probB],external-t)
    for a in range(2):
        for mode in MODES:
            binding=("validation",data["group"],data["sid"][a],"validation-clock","CLOCK_MONOTONIC",a+1,1,0)
            engine=stream.Issuance(model.model,model.policy,binding)
            def compare(row):
                if row["tick_ns"]>HORIZON:
                    return
                p,reason,prob,_=outputs[a,mode,row["tick_ns"]]
                require([row["point"][c] for c in CODES]==p and row["reason"]==reason,"causal decisions")
                for c,x in zip(CODES,prob):
                    val=row["measured_probability"][c]
                    require(x is val or (x is not None and val is not None and abs(x-val)<1e-12),"probability recount")
            for when,sample in pending[a,mode]:
                engine.receive(binding,sample,when,compare)
            engine.advance(max(engine.now,HORIZON),compare)
    require(len(outputs)==2*len(MODES)*len(TICKS),"incomplete scheduled delivery")
    return outputs


def compute(folder):
    reg=HERE/"registration.json"
    for fn,pin in json.loads(reg.read_bytes())["files"].items():
        require(digest(HERE/fn)==pin,"source pin")
    q=HERE.parent/"workflow_queue_v2/measured"
    model=stream.runtime.load_model(q/"wq2-model.json",stream.MODEL_SHA,q/"wq2-policy.json",stream.POLICY_SHA)
    pins={}
    matrices=defaultdict(Counter)
    bounds=defaultdict(Counter)
    edges=defaultdict(list)
    delivery=defaultdict(list)
    sources=Counter()
    source_delay=defaultdict(list)
    paired=defaultdict(Counter)
    roster=set()
    boots=set()
    for g in range(GROUPS):
        p=folder/f"g{g:02d}.json.gz"
        pins[p.name]=digest(p)
        with gzip.open(p,"rb") as f:
            d=json.load(f)
        require(d["group"]==g and d["registration_sha256"]==digest(reg),"registered group mismatch")
        boots.add(d["boot_sha256"])
        require(not roster.intersection(d["sid"]) and len(set(d["sid"]))==2,"reused SID")
        roster.update(d["sid"])
        for a in (0,1):
            expected=sorted((code,len(delays),offset) for offset,code,delays in plan(g,a))
            seen=sorted((code,n,offset) for actor,code,n,offset,*_ in d["calls"] if actor==a)
            require(expected==seen,"independent caller roster incomplete")
            require(all(0<lo<=hi<=lo_end<=hi_end<HORIZON for actor,code,n,offset,lo,hi,lo_end,hi_end in d["calls"] if actor==a),"caller intervals")
            require(d["changes"][a]==d["emitted"][a]+d["suppressed"][a] and
                    d["delivered"][a]==d["foreign_rejected"][1-a],"notification effects")
        for key in ("changes","emitted","suppressed","delivered","foreign_rejected"):
            sources[key]+=sum(d[key])
        for kind,actor,seq,stamp,ingress,*_ in d["reads"]:
            source_delay[kind].append(ingress-stamp)
        outputs=reconcile(d,model)
        for a in (0,1):
            for m in MODES:
                delivery[m].extend(outputs[a,m,t][3] for t in TICKS)
            for ci,c in enumerate(CODES):
                iv=sorted(r[4:] for r in d["calls"] if r[0]==a and r[1]==c and r[2]==3)
                for t in TICKS:
                    y=truth(iv,t)
                    for m in MODES:
                        z,reason,_,_=outputs[a,m,t]
                        outcome="unknown" if y is None else {(1,1):"TP",(1,0):"FN",(0,1):"FP",(0,0):"TN"}[y,z[ci]]
                        for stratum in ["all",phase(t)]+(["available_periods"] if phase(t)!="silence" else []):
                            matrices[m,c,stratum][outcome]+=1
                            matrices[m,c,stratum]["fresh" if reason is None else "assumed"]+=1
                    old,new=(outputs[a,m,t][0][ci] for m in MODES)
                    if y is not None:
                        for stratum in ("all",phase(t)):
                            paired[c,stratum]["corrected" if old!=y and new==y else
                                              "worsened" if old==y and new!=y else "unchanged"]+=1
                for m in MODES:
                    whole=bounds[m,c,"session"]
                    whole["positive" if iv else "negative"]+=1
                    if iv:
                        whole["positive_ever_detected_on_known_tick"]+=int(any(truth(iv,t)==1 and outputs[a,m,t][0][ci] for t in TICKS))
                    else:
                        whole["negative_ever_marked"]+=int(any(outputs[a,m,t][0][ci] for t in TICKS))
                for i,(lo,hi,end,upper_end) in enumerate(iv):
                    next_entry=iv[i+1][0] if i+1<len(iv) else HORIZON+1
                    for direction,start,stop,want in (("entry",hi,end,1),("exit",upper_end,next_entry,0)):
                        candidates=[t for t in TICKS if start<=t<stop and truth(iv,t)==want]
                        for m in MODES:
                            strata=("all",phase(start))+(("available_periods",) if phase(start)!="silence" else ())
                            for stratum in strata:
                                key=m,c,stratum
                                b=bounds[key]
                                b[direction+"_registered"]+=1
                                if not candidates:
                                    b[direction+"_unscorable"]+=1
                                    continue
                                b[direction+"_opportunities"]+=1
                                b[direction+"_first_errors"]+=int(outputs[a,m,candidates[0]][0][ci]!=want)
                                hit=next((t for t in candidates if outputs[a,m,t][0][ci]==want),None)
                                if hit is None:
                                    b[direction+"_never_correct_before_boundary"]+=1
                                else:
                                    edges[m,c,stratum,direction].append(hit-start)
    def cells(table):
        return {"/".join(key):dict(value) for key,value in sorted(table.items())}
    b0={(m,c,d):bounds[m,c,"available_periods"][d+"_first_errors"] for m in MODES for c in CODES for d in ("entry","exit")}
    return dict(groups=GROUPS,unique_sessions=len(roster),boot_generations=len(boots),ticks_per_session=len(TICKS),
                total_ticks_per_arm=len(TICKS)*len(roster),source=sources,snapshot_to_ingress_ns={k:timing(v) for k,v in source_delay.items()},
                registered_primary_both_boundaries_improved_for_both_codes=all(b0["notify",c,s]<b0["poll",c,s] for c in CODES for s in ("entry","exit")),
                confusion=cells(matrices),paired=cells(paired),boundaries_and_sessions=cells(bounds),
                lag_to_first_correct_tick_ns={"/".join(k):timing(v) for k,v in edges.items()},
                local_receiver_delivery_ns={k:{**timing(v),"over_15ms":sum(i>PERIOD for i in v)} for k,v in delivery.items()},
                input_sha256=pins,registration_sha256=digest(reg))


if __name__=="__main__":
    folder=HERE/"measured"
    report=compute(folder)
    target=folder/"result.json"
    if sys.argv[1:]==["--save"]:
        with target.open("x",encoding="utf-8",newline="\n") as f:
            json.dump(report,f,indent=2,sort_keys=True)
            f.write("\n")
    else:
        require(report==json.loads(target.read_bytes()),"stored result differs")
    print(json.dumps({key:report[key] for key in ("groups","unique_sessions","total_ticks_per_arm","source","registered_primary_both_boundaries_improved_for_both_codes","local_receiver_delivery_ns")},sort_keys=True))
