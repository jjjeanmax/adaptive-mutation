"""Reconcile bounded stream trial inputs, actual consumer output and external delivery times."""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path


HERE=Path(__file__).resolve().parent
PERIOD=15_000_000
BASE_FIELDS=("a","b","a_depth","b_depth")


def load(path):
    return json.loads(path.read_bytes())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit(root):
    src=load(root/"inputs.json")
    obs=load(root/"observations.json")
    receipt=load(root/"receipt.json")
    if (sha(root/"inputs.json")!=receipt["source_receipts_sha256"] or
        sha(root/"observations.json")!=receipt["consumer_receipts_sha256"]):
        raise ValueError("input evidence digest changed")
    binding=obs["ready"]["binding"]
    if binding!=src["binding"] or receipt["boot_id"]!=binding[3] or not receipt["boot_stable"]:
        raise ValueError("guest clock/source mismatch")
    inputs=src["source"]["samples"]
    latest_by_stamp={}
    previous=None
    peak=[0,0]
    for r in inputs:
        if previous is None or r["slot"]!=previous["slot"]+1 or r["received_ns"]-previous["received_ns"]>18_000_000:
            peak=[0,0]
        for i,k in enumerate(("a","b")):
            peak[i]=max(peak[i],r[k+"_depth"]) if r["ok"] and r[k]>0 else 0
        latest_by_stamp[r["received_ns"]]=(r,tuple(peak))
        previous=r
    model_path=HERE/"measured/wq2-model.json"
    policy_path=HERE/"measured/wq2-policy.json"
    if (sha(model_path)!=receipt["implementation_sha256"]["wq2-model.json"] or
            sha(policy_path)!=receipt["implementation_sha256"]["wq2-policy.json"]):
        raise ValueError("deployed weights/policy differ")
    model,policy=load(model_path),load(policy_path)
    counters=Counter()
    server,delivery=[],[]
    issue_times=[]
    first_recovery_ns=None
    last_failure_ns=None
    mismatches=[]
    for message in obs["events"]:
        d=message["event"]
        if d["type"]!="decision":
            continue
        tick=d["tick_ns"]
        issue_times.append(tick)
        if d["binding"]!=binding:
            raise ValueError("wrong identity in decision")
        if d["reason"]:
            counters[d["reason"]]+=1
            good=(d["decision_basis"]=="train_prevalence" and d["measured_probability"]=={"A":None,"B":None}
                  and d["history_peak"] is None and d["assumed_prevalence"]==model["train_prevalence"])
            values=model["train_prevalence"]
            if d["reason"]=="no_received_sample":
                good=good and d["age_ns"] is None and d["consumer_arrival_ns"] is None
            elif d["reason"]=="queue_sample_failed":
                failed,_=latest_by_stamp[tick-d["age_ns"]]
                good=good and not failed["ok"]
                last_failure_ns=tick
        else:
            counters["fresh_queue"]+=1
            r,peak=latest_by_stamp[tick-d["age_ns"]]
            good=(r["ok"] and 0<=d["age_ns"]<=18_000_000 and
                  r["received_ns"]<=d["consumer_arrival_ns"]<tick and
                  d["history_peak"]==dict(zip(("A","B"),peak)) and d["assumed_prevalence"] is None)
            vector=[v for x in (*[r[n] for n in BASE_FIELDS],*peak) for v in (x,1)]
            values={}
            for c in ("A","B"):
                h=model["heads"][c]
                z=(sum((x-m)/s*w for x,m,s,w in zip(vector,model["mean"],model["scale"],h["coefficients"]))+
                      h["intercept"])/h["temperature"]
                values[c]=1/(1+math.exp(-z)) if z>=0 else math.exp(z)/(1+math.exp(z))
                good=good and abs(values[c]-d["measured_probability"][c])<=1e-12
            if last_failure_ns is not None and first_recovery_ns is None:
                first_recovery_ns=tick
        if not good or d["point"]!={c:int(p>=policy["thresholds"][c]) for c,p in values.items()}:
            mismatches.append(tick)
        server.append(d["issued_ns"]-tick)
        delivery.append(message["observer_receive_ns"]-tick)
        if not tick<=d["issued_ns"]<=message["observer_receive_ns"]:
            raise ValueError("receiver ordering")
    n=(receipt["stop_written_bracket"][0]-binding[-1])//PERIOD
    grid=[binding[-1]+i*PERIOD for i in range(1,n+1)]
    if issue_times[:n]!=grid or len(set(issue_times))!=len(issue_times):
        raise ValueError("initial grid missing or duplicated")
    def timing(values):
        ordered=sorted(values)
        return {"p50_ms":ordered[(len(ordered)-1)//2]/1e6,
                "p95_ms":ordered[math.ceil(.95*len(ordered))-1]/1e6,"max_ms":max(ordered)/1e6,
                "late_over_15ms":sum(i>PERIOD for i in ordered)}
    return {"scope":"One benign real stream/CLI reliability test. No ground-truth labels or accuracy estimate.",
            "boot_id":binding[3],"qualification_receipt_sha256":sha(root/"receipt.json"),
            "deployment_sha256":receipt["implementation_sha256"],"run_id":binding[0],
            "duration_to_stop_seconds":(receipt["stop_written_bracket"][0]-binding[-1])/1e9,
            "expected_ticks_before_stop":n,"observed_ticks":len(issue_times),
            "missing_ticks_before_stop":len(set(grid)-set(issue_times)),"extra_ticks_after_stop_send_began":len(issue_times)-n,
            "duplicate_ticks":len(issue_times)-len(set(issue_times)),
            "binary_answers":len(issue_times)*2,"fallback_ticks":len(issue_times)-counters["fresh_queue"],
            "reasons":dict(counters),"real_observer_failure":src["source"]["observed_failure"],
            "registered_and_foreign_three_page_calls":src["source"]["read_calls"],
            "source_receipts":len(inputs),"skipped_source_poll_slots":src["source"]["skipped_poll_slots"],
            "source_receipts_sha256":sha(root/"inputs.json"),"receiver_log_sha256":sha(root/"observations.json"),
            "first_fresh_tick_after_failure_s":None if first_recovery_ns is None else (first_recovery_ns-binding[-1])/1e9,
            "producer_delay":timing(server),"external_receiver_delay":timing(delivery),
            "independent_decision_reconstruction_mismatches":len(mismatches),
            "process_exit_status":receipt["exit_status"],"last_event":obs["events"][-1]["event"]["type"]}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root",type=Path)
    args=parser.parse_args()
    print(json.dumps(audit(args.root),indent=2,sort_keys=True))
