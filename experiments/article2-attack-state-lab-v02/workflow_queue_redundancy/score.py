"""Verify the sealed protocol and reconstruct every registered tick from physical raw receipts."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0, str(LAB))
from workflow_queue_v2 import stream

MS = 1_000_000
TICKS = range(15*MS, 5250*MS+1, 15*MS)
PHASES = ("ordinary", "primary_cut", "both_cut", "reserve_wrong_sid", "restored")
FIELDS = ("a", "b", "a_depth", "b_depth")
METRICS = ("TP","FN","FP","TN","unknown","fresh","fallback")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def truth_at(calls, tick):
    if any(b <= tick < c for _,b,c,_ in calls):
        return 1
    if any(a <= tick < d for a,_,_,d in calls):
        return None
    return 0


def accepted(row, actor):
    return row[2] == 0 and row[3] == actor


def qualified_rows(raw, actor, mode):
    for who,slot,p,r in raw["receipts"]:
        if who != actor:
            continue
        check(p[0]<=p[1]<=r[0]<=r[1], "reversed physical receipt")
        for read in (p,r):
            check((len(read)==8 and read[3] in (0,1) and all(type(n) is int and n>=0 for n in read[4:])
                   and read[6]<=read[4] and read[7]<=read[5]) if read[2]==0
                  else (len(read)==4 and read[3] is None), "invalid source receipt")
        # A primary success requires no reserve vote. A reserve is already available
        # only at its own later receipt. A failure from both is available after both.
        use=p if mode=="primary" or accepted(p,actor) else r
        ok=accepted(use,actor)
        yield dict(slot=slot, lower_ns=use[0], received_ns=use[1], ok=ok,
                   **dict(zip(FIELDS,use[4:] if ok else [None]*4)))


def estimate(raw, actor, mode, sealed):
    # Monotonic offsets preserve all inequalities; identifiers below are public
    # aliases for the validated real caller generations, never model features.
    b=("transport-study",0,format(actor+1,"032x"),raw["boot_sha256"],"CLOCK_MONOTONIC",actor+1,1,0)
    state=stream.Issuance(sealed.model,sealed.policy,b)
    output=[]
    prev=-1
    for sample in qualified_rows(raw,actor,mode):
        check(sample["slot"]>prev,"slot reordered")
        prev=sample["slot"]
        rc=state.receive(b,sample,sample["received_ns"],output.append)
        check(rc in ("accepted","reset_failed_receipt"),"unexpected model receipt "+rc)
    state.advance(max(TICKS[-1],state.now),output.append)
    answers={row["tick_ns"]:row for row in output if row["tick_ns"]<=TICKS[-1]}
    check(list(answers)==list(TICKS),"registered ticks incomplete")
    return answers


def validate(raw):
    check(raw["unprivileged"] and raw["clock"]=="CLOCK_MONOTONIC" and
          len(set(raw["caller_generation_sha256"]))==2 and len(raw["boot_sha256"])==64,"guest identity")
    check([k[0] for k in raw["phase_brackets_ns"]]==list(PHASES),"physical phase sequence")
    for i,(_,a,b) in enumerate(raw["phase_brackets_ns"]):
        check(i*1050*MS<=a<=b<(i+1)*1050*MS,"unbounded phase change")
    check(len(raw["calls"])==50,"missing calls")
    for actor in (0,1):
        observed=[]
        for who,code,n,offset,a,b,c,d in raw["calls"]:
            if who!=actor:
                continue
            check(a<=b<=c<=d and a>=offset*MS,"bad external lifecycle")
            observed.append((offset,code,n))
        expected=[]
        first,second="AB" if actor==0 else "BA"
        for i in range(5):
            expected.extend((1050*i+offset,code,n) for offset,code,n in
                            ((65,first,3),(325,second,3),(595,first,1),(605,first,1),(795,(first,second)[i%2],3)))
        check(sorted(observed)==expected,"registered ordinary work incomplete")


def evaluate(raw, sealed):
    validate(raw)
    counts={mode:{phase:{c:Counter({metric:0 for metric in METRICS}) for c in "AB"}
                  for phase in (*PHASES,"all")} for mode in ("primary","dual")}
    changes=Counter()
    paths={phase:Counter() for phase in PHASES}
    for actor in (0,1):
        points={mode:estimate(raw,actor,mode,sealed) for mode in counts}
        calls={code:[row[4:] for row in raw["calls"] if row[:3]==[actor,code,3]] for code in "AB"}
        for tick in TICKS:
            phase=PHASES[min((tick-1)//(1050*MS),4)]
            for code,bounds in calls.items():
                y=truth_at(bounds,tick)
                for mode in counts:
                    row=points[mode][tick]
                    pred=row["point"][code]
                    metric="unknown" if y is None else (("TN","FP"),("FN","TP"))[y][pred]
                    for part in (phase,"all"):
                        counts[mode][part][code][metric]+=1
                        counts[mode][part][code]["fresh" if row["reason"] is None else "fallback"]+=1
                    if phase in ("both_cut","reserve_wrong_sid"):
                        _,_,finish=raw["phase_brackets_ns"][PHASES.index(phase)]
                        if tick>finish+18*MS:
                            check(row["reason"] is not None,"failed/wrong-SID paths appear fresh")
                if y is not None:
                    old,new=(points[m][tick]["point"][code] for m in ("primary","dual"))
                    if old!=new:
                        changes[phase+"/"+code+("/corrected" if new==y else "/worsened")]+=1
    for actor,slot,p,r in raw["receipts"]:
        phase=max((i for i,(_,_,finish) in enumerate(raw["phase_brackets_ns"]) if p[0]>=finish),default=0)
        label=PHASES[phase]
        for k,read in (("primary",p),("reserve",r)):
            status="valid" if accepted(read,actor) else "wrong_sid" if read[2]==0 else "os_error_"+str(read[2])
            paths[label][k+"/"+status]+=1
        if label=="primary_cut":
            check(p[2]!=0,"physically closed primary returned a reading")
        if label=="both_cut":
            check(p[2]!=0 and r[2]!=0,"physically closed peer answered")
        if label=="reserve_wrong_sid":
            check(p[2]!=0 and r[2]==0 and r[3]==1-actor,"invalid actual wrong-SID exercise")
    passed=(all(counts["dual"]["primary_cut"][c]["FN"]<counts["primary"]["primary_cut"][c]["FN"] for c in "AB")
            and all(counts["dual"]["restored"][c]["fresh"]>0 for c in "AB"))
    return {"target":"ordinary_work_A_B","inference_mode":"causal_replay","registered_ticks_per_sid":len(TICKS),
            "registered_sids":2,"ordinary_calls":len(raw["calls"]),"source_slots_by_sid":[sum(row[0]==a for row in raw["receipts"]) for a in (0,1)],
            "phase_tick_rule":"((phase_start, phase_end]] from registered offsets; actual transitions retained separately",
            "counts":counts,"changed_known_decisions":changes,"path_read_counts":paths,"technical_acceptance_met":passed}


def run():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save",action="store_true",help="create the result once")
    args=parser.parse_args()
    manifest=json.loads((HERE/"registration.json").read_bytes())
    for name,pin in manifest["files_sha256"].items():
        check(sha(HERE/name)==pin,"source/protocol pin mismatch "+name)
    rawpath=HERE/"measured"/"capture.json.gz"
    with gzip.open(rawpath,"rb") as f:
        raw=json.load(f)
    art=LAB/"workflow_queue_v2"/"measured"
    sealed=stream.runtime.load_model(art/"wq2-model.json",stream.MODEL_SHA,art/"wq2-policy.json",stream.POLICY_SHA)
    out={**evaluate(raw,sealed),"input_sha256":sha(rawpath),"registration_sha256":sha(HERE/"registration.json")}
    result=HERE/"measured"/"result.json"
    if args.save:
        with result.open("x", encoding="utf-8",newline="\n") as f:
            json.dump(out,f,indent=2,sort_keys=True)
            f.write("\n")
    else:
        check(json.loads(result.read_bytes())==out,"stored report differs from independently reproducible recount")
    print(json.dumps({k:out[k] for k in ("input_sha256","registered_sids","registered_ticks_per_sid","technical_acceptance_met")}))


if __name__=="__main__":
    run()
