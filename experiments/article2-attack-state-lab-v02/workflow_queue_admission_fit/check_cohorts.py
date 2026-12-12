"""Verify split independence, acquisition chronology, neutral caller assignments and physical receipts."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from workflow_queue_admission_fit.workload import schedule, SPLITS
from workflow_queue_lineage.workload import CODES, GROUPS, HORIZON, PERIOD


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def summarize(last):
    registered=digest(HERE/"registration.json")
    all_sids=set()
    all_epochs=set()
    known_boot=set()
    last_end=0
    results={}
    previous=HERE.parent/"workflow_queue_admission"/"measured"
    old_sids=set()
    for path in previous.glob("g*.json.gz"):
        with gzip.open(path,"rt",encoding="utf-8") as file:
            old_sids.update(json.load(file)["sid"])
    check(len(old_sids)==24,"prior 24-session cohort missing")
    for split in SPLITS[:SPLITS.index(last)+1]:
        directory=HERE/"measured"/split
        files=sorted(directory.glob("g*.json.gz"))
        check(len(files)==GROUPS,"incomplete split")
        modes=("q4","fit") if split=="TEST" else ("q4",)
        seal=digest(HERE/"frozen.json") if split=="TEST" else None
        stats={"groups":len(files),"sessions":0,"successful_calls":0,"q4_delivered":0,
               "q4_over_deadline":0,"q4_max_delay_ns":0,"first_utc_ns":None,
               "last_utc_ns":None, "files":{}}
        if split=="TEST":
            stats.update(fit_delivered=0,fit_over_deadline=0,fit_max_delay_ns=0)
        for g,path in enumerate(files):
            with gzip.open(path,"rt",encoding="utf-8") as f:
                d=json.load(f)
            check(d["group"]==g and d["registration_sha256"]==registered and d["split"]==split and d["frozen_sha256"]==seal,"registration")
            begin,end=d["bracket_utc_ns"]
            check(last_end<=begin<end,"collection chronology")
            last_end=end
            stats["first_utc_ns"]=stats["first_utc_ns"] or begin
            stats["last_utc_ns"]=end
            stats["files"][path.name]=digest(path)
            known_boot.add(d["boot_sha256"])
            check(len(set(d["sid"]))==2 and not all_sids.intersection(d["sid"]) and not old_sids.intersection(d["sid"]),"session reused")
            check(len(set(d["epoch"]))==2 and not all_epochs.intersection(d["epoch"]),"epoch reused")
            all_sids.update(d["sid"])
            all_epochs.update(d["epoch"])
            stats["sessions"]+=2
            for a in range(2):
                plan=sorted((c,len(v),o) for o,c,v in schedule(split,g,a))
                calls=sorted((r[1],r[2],r[3]) for r in d["calls"] if r[0]==a)
                check(calls==plan and all(0<r[4]<=r[5]<=r[6]<=r[7]<HORIZON for r in d["calls"] if r[0]==a),"caller intervals or roster")
                stats["successful_calls"]+=len(calls)
                check(d["emitted"][a]==sum(k=="change" and actor==a for k,actor,*rest in d["reads"])==d["foreign_rejected"][1-a],"foreign-SID control")
            observed=set()
            for arrival,actor,mode,tick,issue,a,b,basis,*extra in d["events"]:
                check(actor in (0,1) and mode in modes and tick<=issue<=arrival and tick in range(PERIOD,HORIZON+1,PERIOD),"receiver timeline")
                check(type(a) is int and a in (0,1) and type(b) is int and b in (0,1),"invalid point")
                check((actor,mode,tick) not in observed,"duplicate tick")
                check((not extra and mode=="q4") or (len(extra)==1 and mode=="fit" and all(0<=extra[0][c]<=1 for c in CODES)),"probability")
                observed.add((actor,mode,tick))
                stats[mode+"_delivered"]+=1
                stats[mode+"_over_deadline"]+=int(arrival-tick>PERIOD)
                stats[mode+"_max_delay_ns"]=max(stats[mode+"_max_delay_ns"],arrival-tick)
            check(len(observed)==2*len(modes)*(HORIZON//PERIOD),"missing physical outputs")
        results[split]=stats
    check(len(known_boot)==1,"guest boot changed")
    return {"registration_sha256":registered,"independent_enrolled_sessions":len(all_sids),
            "disjoint_from_previous_wq4_sessions":len(old_sids),"splits":results}


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--through",choices=SPLITS,default="TEST")
    args=parser.parse_args()
    print(json.dumps(summarize(args.through),indent=2,sort_keys=True))
