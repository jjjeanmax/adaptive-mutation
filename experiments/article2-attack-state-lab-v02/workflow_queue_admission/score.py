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
from workflow_queue_lineage.method import Session as Lineage
from workflow_queue_admission.method import Session as Admission
from workflow_queue_lineage.workload import CODES,GROUPS,HORIZON,MS,PERIOD,phase,schedule

MODES=("q3","q4")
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


def verify_points(d):
    actual={}
    for arr,a,mode,t,emit,A,B,why in d["events"]:
        check((a,mode,t) not in actual and t<=emit<=arr and mode in MODES and a in (0,1),"delivery mismatch")
        actual[a,mode,t]=([A,B],why,arr-t)
    check(len(actual)==2*len(MODES)*len(TICKS),"incomplete decision schedule")
    evidence=Counter()
    for a in range(2):
        sid,epoch=d["sid"][a],d["epoch"][a]
        models={"q3":Lineage(sid,epoch),"q4":Admission(sid,epoch),"null":Admission(sid,epoch)}
        packets=[r for r in d["reads"] if r[1]==a]
        physical={0:(0,[])}
        receipts={}
        previous=set()
        for actor,rev,stamp,inventory in d["source_history"]:
            if actor!=a:
                continue
            check(rev==len(physical) and stamp>=physical[rev-1][0],"physical revision sequence")
            physical[rev]=(stamp,inventory)
            tokens=set()
            for code,token,count in inventory:
                if token not in previous:
                    check(token not in receipts,"reused source token")
                    receipts[token]=[sid,epoch,code,token,count,stamp,rev]
                    evidence["unique_physical_admissions"]+=1
                tokens.add(token)
            previous=tokens
        idx=0
        for t in TICKS:
            while idx<len(packets) and packets[idx][4]<t:
                typ,_,rev,stamp,when,slot,items=packets[idx]
                idx+=1
                check(0<=stamp<=when and typ in ("poll","change"),"source timing")
                check(rev in physical and physical[rev][0]<=stamp and phase(stamp)!="silence","physical revision")
                triples=[row[:3] for row in items]
                check(triples==physical[rev][1],"observed census differs from physical inventory")
                for code,token,count,receipt in items:
                    check(receipts[token]==receipt,"proof differs from first complete physical observation")
                    evidence["verified_proof_occurrences"]+=1
                    if phase(receipt[5])=="silence" and phase(stamp)=="restored":
                        evidence["occurrences_recovered_with_in_cut_measurement"]+=1
                variants={"q3":triples,"q4":items,"null":[[*r,None] for r in triples]}
                for key,model in models.items():
                    check(model.receive(sid,epoch,rev,stamp,when,variants[key])=="queued","own input")
            answers={key:model.decide(t) for key,model in models.items()}
            for mode in MODES:
                pt,basis,_=actual[a,mode,t]
                check(pt==[answers[mode]["point"][c] for c in CODES] and basis==answers[mode]["basis"],"online/replay mismatch")
            check(answers["q3"]["point"]==answers["null"]["point"],"removing all admission proofs changed baseline points")
    return actual,evidence


def compute(folder):
    reg=HERE/"registration.json"
    for fn,pin in json.loads(reg.read_bytes())["files"].items():check(digest(HERE/fn)==pin,"source pin")
    evidence=Counter()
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
        physical,group_evidence=verify_points(d)
        evidence.update(group_evidence)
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
                            basis[mode,c,label][reason[c]]+=1
                            scenarios[mode,c,label,",".join(map(str,case)) or "empty"][metric]+=1
                    if y is not None:
                        for label in strata:
                            pairs[c,label]["corrected" if pt["q3"]!=y and pt["q4"]==y else
                                           "worsened" if pt["q3"]==y and pt["q4"]!=y else "unchanged"]+=1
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
    criteria={}
    for c in CODES:
        positive=counts["q4",c,"available"]["TP"]
        denom=positive+counts["q4",c,"available"]["FN"]
        sessions_c=states["q4",c]
        criteria[c]={
            "whole_negative_clean": sessions_c["positive"]>0 and sessions_c["negative"]>0 and sessions_c["whole_negative_ever_positive"]==0,
            "available_known_recall_at_least_90_percent": denom>0 and positive*10>=denom*9,
            "fewer_restored_false_negatives_than_q3": counts["q4",c,"restored"]["FN"]<counts["q3",c,"restored"]["FN"],
            "points_on_every_tick": len(times["q4"])==len(sessions)*len(TICKS),
        }
    return dict(criteria=criteria,pass_all=all(all(v.values()) for v in criteria.values()),
                admission_evidence=evidence,null_proof_ablation_matches_q3=True,groups=GROUPS,sessions=len(sessions),registered_ticks_per_arm=len(sessions)*len(TICKS),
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
