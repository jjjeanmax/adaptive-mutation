"""Reproduce the external receiver's online choices and count every registered tick."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
import math
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from workflow_queue_v2 import stream
from workflow_queue_redundancy.score import truth_at

MS=1_000_000
TICKS=range(15*MS,5250*MS+1,15*MS)
PHASES=("ordinary","primary_cut","both_cut","reserve_binding_mismatch","restored")
MODES=("primary","dual")
FIELDS=("a","b","a_depth","b_depth")


def check(ok,why):
    if not ok:
        raise ValueError(why)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def phase_at(tick):
    return PHASES[(tick-1)//(1050*MS)]


def health(row,actor,epoch):
    if row[2]:
        check(len(row)==5 and row[3:]==[None,None],"bad failed read")
        return "os_error_"+str(row[2])
    check(len(row)==9 and all(type(v) is int and v>=0 for v in row[5:]) and
          row[7]<=row[5] and row[8]<=row[6],"invalid response")
    if row[3]!=actor:
        return "wrong_sid"
    if row[4]!=epoch:
        return "wrong_epoch"
    return "bound"


def quantiles(xs):
    if not xs:
        return None
    xs=sorted(xs)
    return {k:xs[math.ceil(q*len(xs))-1] for k,q in (("median_ns",.5),("p95_ns",.95),("max_ns",1))}


def evaluate(raw,model):
    check(raw["external_receiver"] and raw["unprivileged"] and len(set(raw["process_sha256"]))==4,"process isolation")
    check(len(set(raw["epochs"]))==2 and [e[0] for e in raw["phase_brackets_ns"]]==list(PHASES),"source epochs/phases")
    check(len(raw["calls"])==50,"caller ledger incomplete")
    oracle={}
    for who in range(2):
        order="AB" if who==0 else "BA"
        plan=[(phase*1050+offset,code,n) for phase in range(5) for offset,code,n in
              ((65,order[0],3),(325,order[1],3),(595,order[0],1),(605,order[0],1),(795,order[phase%2],3))]
        check(sorted((off,code,n) for a,code,n,off,*_ in raw["calls"] if a==who)==plan,"caller roster")
        for code in "AB":
            bounds=[x[4:] for x in raw["calls"] if x[:3]==[who,code,3]]
            check(all(a<=b<=c<=d for a,b,c,d in bounds),"caller brackets")
            oracle[who,code]=bounds
    actual={}
    duplicate=0
    for event in raw["external_events"]:
        arrived,who,mode,tick,issued,*_=event
        check(tick in TICKS and tick<=issued<=arrived and who in (0,1) and mode in MODES,"delivery chronology/key")
        key=(who,mode,tick)
        if key in actual:
            duplicate+=1
        else:
            actual[key]=event
    decisions={}
    read_stats={phase:Counter() for phase in PHASES}
    for who in range(2):
        b=("live-recount",0,format(who+1,"032x"),raw["boot_sha256"],"CLOCK_MONOTONIC",who+1,1,0)
        engines={m:stream.Issuance(model.model,model.policy,b) for m in MODES}
        out={m:[] for m in MODES}
        dispatch={(m,i):(arrival,outcome) for m,i,arrival,outcome in raw["dispatches"][who]}
        check(len(dispatch)==len(raw["dispatches"][who]),"duplicate dispatch")
        for actor,slot,p,r in raw["receipts"]:
            if actor!=who:
                continue
            check(p[0]<=p[1]<=r[0]<=r[1],"primary/reserve chronology")
            ph=max((i for i,(_,_,end) in enumerate(raw["phase_brackets_ns"]) if p[0]>=end),default=0)
            a,res=(health(path,who,raw["epochs"][who]) for path in (p,r))
            read_stats[PHASES[ph]]["primary/"+a]+=1
            read_stats[PHASES[ph]]["reserve/"+res]+=1
            if ph in (1,2,3):
                check(a.startswith("os_error_"),"closed primary accepted")
            if ph==2:
                check(res.startswith("os_error_"),"closed reserve accepted")
            if ph==3:
                check(res==("wrong_sid" if who==0 else "wrong_epoch"),"binding fault did not occur")
            for mode in MODES:
                source,status=(p,a) if mode=="primary" or a=="bound" else (r,res)
                ok=status=="bound"
                row=dict(slot=slot,lower_ns=source[0],received_ns=source[1],ok=ok,
                         **dict(zip(FIELDS,source[5:] if ok else [None]*4)))
                arrival,expected=dispatch.pop((mode,slot))
                check(arrival>=row["received_ns"],"source used before receipt")
                rc=engines[mode].receive(b,row,arrival,out[mode].append)
                check(rc==expected,"dispatch eligibility mismatch")
        check(not dispatch,"unexpected dispatch")
        for m in MODES:
            engines[m].advance(max(TICKS[-1],engines[m].now),out[m].append)
            for d in out[m]:
                if d["tick_ns"] in TICKS:
                    decisions[who,m,d["tick_ns"]]=d
    check(len(decisions)==len(TICKS)*4,"replay schedule incomplete")
    counts={m:{phase:{c:Counter(dict.fromkeys(("TP","FN","FP","TN","unknown","missing","fresh","fallback"),0))
                      for c in "AB"} for phase in (*PHASES,"all")} for m in MODES}
    delivery={m:{p:dict(expected=0,received=0,missing=0,late=0,issue=[],arrival=[]) for p in (*PHASES,"all")} for m in MODES}
    mismatch=0
    max_p_error=0.
    missed_common=Counter()
    for (who,m,tick),replay in decisions.items():
        event=actual.get((who,m,tick))
        phase=phase_at(tick)
        for part in (phase,"all"):
            t=delivery[m][part]
            t["expected"]+=1
            if event is None:
                t["missing"]+=1
            else:
                t["received"]+=1
                t["late"]+=int(event[0]-tick>15*MS)
                t["issue"].append(event[4]-tick)
                t["arrival"].append(event[0]-tick)
        if event:
            arrived,_,_,_,issued,a,b,reason,age,pa,pb=event
            differs=([a,b]!=[replay["point"][c] for c in "AB"] or reason!=replay["reason"] or age!=replay["age_ns"])
            for pp,c in zip((pa,pb),"AB"):
                pr=replay["measured_probability"][c]
                if pp is None or pr is None:
                    differs|=pp!=pr
                else:
                    err=abs(pp-pr)
                    max_p_error=max(max_p_error,err)
                    differs|=err>1e-12
            mismatch+=int(differs)
            if phase in ("both_cut","reserve_binding_mismatch") and tick>raw["phase_brackets_ns"][PHASES.index(phase)][2]+18*MS:
                missed_common[m]+=int(reason is None)
        for idx,c in enumerate("AB"):
            truth=truth_at(oracle[who,c],tick)
            for part in (phase,"all"):
                counter=counts[m][part][c]
                if event is None:
                    counter["missing"]+=1
                elif truth is None:
                    counter["unknown"]+=1
                else:
                    counter[(("TN","FP"),("FN","TP"))[truth][event[5+idx]]]+=1
                if event is not None:
                    counter["fresh" if event[7] is None else "fallback"]+=1
    for v in delivery.values():
        for t in v.values():
            t["producer_lag"]=quantiles(t.pop("issue"))
            t["external_receiver_lag"]=quantiles(t.pop("arrival"))
    passed=(not mismatch and not duplicate and not sum(missed_common.values())
            and all(delivery[m]["all"]["late"]+delivery[m]["all"]["missing"]==0 for m in MODES)
            and all(counts["dual"]["primary_cut"][c]["FN"]<counts["primary"]["primary_cut"][c]["FN"] and
                    counts["dual"]["restored"][c]["fresh"]>0 for c in "AB"))
    return {"inference_mode":"actual_online_with_external_local_process_receipts",
            "sender_receiver_deadline_ms":15,"scheduled_ticks_per_sid":len(TICKS),"registered_sids":2,
            "counts":counts,"delivery":delivery,"path_read_counts":read_stats,"duplicates":duplicate,
            "causal_replay_mismatches":mismatch,"max_probability_recount_error":max_p_error,
            "common_outage_fresh_after_grace":dict(missed_common),"technical_acceptance_met":passed}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--save",action="store_true")
    args=p.parse_args()
    reg=HERE/"registration.json"
    for name,pin in json.loads(reg.read_bytes())["files_sha256"].items():
        check(digest(HERE/name)==pin,"source pin "+name)
    inputs=HERE/"measured/live.json.gz"
    with gzip.open(inputs,"rb") as f:
        raw=json.load(f)
    art=HERE.parent/"workflow_queue_v2/measured"
    m=stream.runtime.load_model(art/"wq2-model.json",stream.MODEL_SHA,art/"wq2-policy.json",stream.POLICY_SHA)
    out={**evaluate(raw,m),"input_sha256":digest(inputs),"registration_sha256":digest(reg)}
    report=HERE/"measured/result.json"
    if args.save:
        with report.open("x",encoding="utf-8",newline="\n") as f:
            json.dump(out,f,sort_keys=True,indent=2)
            f.write("\n")
    else:
        check(json.loads(report.read_bytes())==out,"stored report differs")
    print(json.dumps({k:out[k] for k in ("input_sha256","causal_replay_mismatches","technical_acceptance_met")}))


if __name__=="__main__":
    main()
