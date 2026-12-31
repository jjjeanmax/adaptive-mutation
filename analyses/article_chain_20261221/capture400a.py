"""Descriptive analysis and operational validation on public query metadata.

AKTIN query metadata. https://doi.org/10.5281/zenodo.14509531, CC BY 4.0.
Only aggregate results and digests are retained. Run with --collect or --verify.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import csv
import io
import json
from pathlib import Path
import random
from statistics import fmean
import sys
from urllib.request import urlopen

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/"experiments"/"article2-attack-state-lab-v02"
sys.path.insert(0,str(LAB))
from phase_outcome_prior import OutcomePrior, Probability

URL="https://zenodo.org/api/records/14509531/files/aktin_broker_query_metadata_anonymized.csv/content"
SHA="32047db2c831d2749f007a7500d8d7ddedfc9c197200f76d65cd408aa1bdc10f"
FINAL=("completed","rejected")


def check(ok):
    if not ok:
        raise ValueError("invalid input or inconsistency")


def get():
    with urlopen(URL,timeout=60) as response:
        raw=response.read(3013325)
    check(sha256(raw).hexdigest()==SHA)
    data=[]
    for row in csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))):
        check(row["automatic_rule"] in ("TRUE","FALSE"))
        data.append((int(row["year"]),row["request_id"],row["node_id"],
                     row["automatic_rule"]=="TRUE",row["last_status"]))
    check(len(data)==len({(r[1],r[2]) for r in data})==76267)
    return data


def distribution(data):
    groups=defaultdict(Counter)
    flags=defaultdict(set)
    years=defaultdict(set)
    for year,request,node,auto,status in data:
        flags[request].add(auto)
        years[request].add(year)
        if status in FINAL:
            groups[request][status]+=1
    check(all(len(x)==1 for x in flags.values()))
    mixed=[v for v in groups.values() if all(v[k] for k in FINAL)]
    return dict(status=Counter(r[-1] for r in data),nodes=len({r[2] for r in data}),
                requests=len(flags),years=Counter(str(len(v)) for v in years.values()),
                final=len(groups),mixed=len(mixed),among_mixed=sum(mixed,Counter()),
                majority_errors=sum(min(v[k] for k in FINAL) for v in groups.values()),
                reject_majority_or_tie=sum(v["rejected"]>=v["completed"] for v in groups.values()))


def interval(summary):
    rng=random.Random(400)
    values=list(summary)
    res=sorted(fmean(rng.choices(values,k=len(values))) for _ in range(2000))
    return dict(groups=len(values),mean=fmean(values),limits=[res[49],res[1950]])


def forecast(data):
    training=[r for r in data if r[0]<=2022]
    testing=[r for r in data if r[0]>=2023]
    crossing={r[1] for r in training}&{r[1] for r in testing}
    fit=[r for r in training if r[1] not in crossing and r[-1] in FINAL]
    m=OutcomePrior()
    for year,request,node,auto,status in fit:
        m.closed(node,auto,status=="rejected")
    check(not {r[1] for r in fit}&{r[1] for r in testing})
    # Forecast *all* rows, regardless of which outcomes are eventually known.
    inputs=sorted([r[:4] for r in testing])
    predictions=[(r,m.predict(r[2],r[3])) for r in inputs]
    signs=sha256(json.dumps(predictions,separators=(',',':')).encode()).hexdigest()
    stats=dict(sha256=SHA,train=Counter(row[-1] for row in fit),test_all=len(testing),
               cross=len(crossing),predictions=signs,unique_train=len({r[1] for r in fit}))
    return stats,predictions,crossing


def score(rows, labels):
    usable=[(r,p,int(labels[r]=="rejected")) for r,p in rows if labels[r] in FINAL]
    scores={}
    for i,name in enumerate(Probability._fields):
        pred=[(p[i],y) for r,p,y in usable]
        # Column order: predict completion, uncertain, predict rejection.
        cm=[[0]*3 for _ in range(2)]
        for p,y in pred:
            cm[y][0 if p<=.05 else 2 if p>=.95 else 1]+=1
        scores[name]=dict(brier=fmean((p-y)**2 for p,y in pred),
                          mean=fmean(p for p,y in pred),confusion=cm)
    diff=[(r,(p.both-y)**2-(p.kind-y)**2) for r,p,y in usable]
    estimates={}
    for i,tag in ((1,"request"),(2,"node")):
        groups=defaultdict(list)
        for key,d in diff:
            groups[key[i]].append(d)
        estimates[tag]=interval(fmean(v) for v in groups.values())
    ranked=defaultdict(lambda:[[],[]])
    for key,p,y in usable:
        ranked[key[1]][y].append(p.both)
    allpairs=Counter()
    by_req=[]
    for done,rejected in ranked.values():
        if done and rejected:
            pairs=Counter("right" if x>y else "tie" if x==y else "wrong"
                          for x in rejected for y in done)
            allpairs.update(pairs)
            by_req.append((pairs["right"]+.5*pairs["tie"])/sum(pairs.values()))
    return dict(status=Counter(labels[r] for r,p in rows),n=len(usable),scores=scores,
                by_group=estimates,paired=allpairs,mixed=len(by_req),
                rank_mean=fmean(by_req) if by_req else None,
                passes=(all(v["limits"][1]<0 for v in estimates.values()) and
                        scores["both"]["brier"]<=scores["kind"]["brier"]))


def run(verify):
    path=HERE/'results400a.json'
    if not verify:
        check(not path.exists())
    data=get()
    audit,preds,cross=forecast(data)
    outcome={r[:4]:r[-1] for r in data}
    allrows=score(preds,outcome)
    distinct=score([p for p in preds if p[0][1] not in cross],outcome)
    report=dict(info=audit,archive=distribution(data),all_test=allrows,distinct=distinct)
    if verify:
        check(report==json.loads(path.read_bytes()))
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(report,f,sort_keys=True,indent=2,allow_nan=False)
            f.write('\n')
    print(audit,report['archive'],allrows['passes'],distinct['passes'])


if __name__=="__main__":
    check(sys.argv[1:] in (["--collect"],["--verify"]))
    run(sys.argv[1]=="--verify")
