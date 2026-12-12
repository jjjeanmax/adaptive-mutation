"""Verify physical final decisions directly from observed receipts and frozen weights."""
from collections import Counter, defaultdict
import gzip
import hashlib
import json
import math
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from workflow_queue_admission.independent_check import audit_physical_births
from workflow_queue_admission_fit.check_cohorts import summarize


def verify():
    cohorts=summarize("TEST")
    seal=json.loads((HERE/"test-registration.json").read_bytes())
    for file,h in seal["files"].items():
        if hashlib.sha256((HERE/file).read_bytes()).hexdigest()!=h:
            raise ValueError("final registration mismatch")
    frozen=json.loads((HERE/"frozen.json").read_bytes())
    counts=defaultdict(Counter)
    sessions=defaultdict(Counter)
    discrepancies=defaultdict(Counter)
    losses=defaultdict(lambda:[0,0.0,0.0])
    proofs=Counter()
    for archive in sorted((HERE/"measured"/"TEST").glob("g*.json.gz")):
        with gzip.open(archive,"rt",encoding="utf-8") as file:
            d=json.load(file)
        births,attached=audit_physical_births(d)
        proofs["unique_physical_admissions"]+=births
        proofs["proof_attachments"]+=attached
        observed={(actor,mode,tick):([a,b],basis,extra) for _,actor,mode,tick,_,a,b,basis,*extra in d["events"]}
        for actor in (0,1):
            records=[r for r in d["reads"] if r[1]==actor]
            cursor=0
            latest=None
            alarms=Counter()
            for tick in range(15_000_000,2_250_000_001,15_000_000):
                while cursor<len(records) and records[cursor][4]<tick:
                    latest=records[cursor]
                    cursor+=1
                fresh=latest is not None and tick-latest[3]<=18_000_000
                strata=["all","ordinary" if tick<=1_530_000_000 else "restored" if tick>1_755_000_000 else "silence"]
                if strata[1]!="silence":
                    strata.append("available")
                for i,code in enumerate(("A","B")):
                    x=[int(fresh),0]+[0]*8
                    if fresh:
                        for k,token,depth,witness in latest[6]:
                            if k==code:
                                # Physical source-journal comparison above verified each witnessed initial count.
                                x[1+min(depth,4)]+=1
                                x[5+min(witness[4],4)]+=1
                    x=[min(2,n) for n in x]
                    h=frozen["heads"][code]
                    z=(h["intercept"]+sum((n-m)/s*w for n,m,s,w in
                       zip(x,h["mean"],h["scale"],h["weights"],strict=True)))/h["temperature"]
                    p=1/(1+math.exp(-z))
                    fit_point,fit_basis,fit_score=observed[actor,"fit",tick]
                    if (abs(fit_score[0][code]-p)>1e-12 or fit_point[i]!=int(p>=h["threshold"])
                        or fit_basis[code]!=("observed_census" if fresh else "no_fresh_census")):
                        raise ValueError("fitted result differs from local receiver")
                    queue_truth=int(fresh and any(k==code and proof[4]==3 for k,token,depth,proof in latest[6]))
                    original=observed[actor,"q4",tick][0][i]
                    if original!=queue_truth:
                        raise ValueError("Q4 did not match fresh, physically witnessed ongoing work")
                    work=[r for r in d["calls"] if r[0]==actor and r[1]==code and r[2]==3]
                    true=1 if any(r[5]<=tick<r[6] for r in work) else None if any(r[4]<=tick<r[7] for r in work) else 0
                    for mode,point in (("fit",fit_point[i]),("q4",original)):
                        alarms[code,mode]+=point
                        error="unknown" if true is None else {(1,1):"TP",(1,0):"FN",(0,1):"FP",(0,0):"TN"}[true,point]
                        for region in strata:
                            counts[f"{mode}/{code}/{region}"][error]+=1
                    if true is not None:
                        for region in strata:
                            loss=losses[f"{code}/{region}"]
                            loss[0]+=1
                            loss[1]+=(p-true)**2
                            loss[2]+=-math.log(p if true else 1-p)
                            label="unchanged" if fit_point[i]==original else "corrected" if fit_point[i]==true else "worsened"
                            discrepancies[f"{code}/{region}"][label]+=1
            for code in ("A","B"):
                negative=not any(r[0]==actor and r[1]==code and r[2]==3 for r in d["calls"])
                if negative:
                    for mode in ("q4","fit"):
                        sessions[f"{mode}/{code}"]["wholly_negative"]+=1
                        sessions[f"{mode}/{code}"]["ever_marked"]+=int(alarms[code,mode]>0)
    return {"verified_original_pairs_per_model":cohorts["splits"]["TEST"]["fit_delivered"],
            "physical_receipts":proofs,"confusion":dict(counts),"whole_negative_sessions":dict(sessions),
            "discordant_with_fixed_rule":dict(discrepancies),
            "brier_logloss":{k:{"n":n,"brier":sq/n,"logloss":ll/n} for k,(n,sq,ll) in losses.items()}}


if __name__=="__main__":
    print(json.dumps(verify(),indent=2,sort_keys=True))
