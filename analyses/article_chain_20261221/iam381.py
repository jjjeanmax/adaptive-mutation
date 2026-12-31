"""Future full-file comparison of 381 against the pinned 375 cohort.

Two passes. Keep only prediction hashes and aggregate counts on disk.
No current session, target, request metadata, or current batch in predict().
"""
from collections import Counter, defaultdict
from itertools import groupby
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture375 as old
from phase_session_channel381 import ChannelHistory
from phase_session_history375 import SessionHistory

METHODS = ("last_open","previous","repeated","fallback","agreement")
VIEWS = ("full","no_end","loss","outage")
MISSES = ("closed","simultaneous","other_actor_open","same_channel_prior",
          "other_channel_prior","first_for_actor")
SEAL = HERE/"seal381iam.json"
RESULTS = HERE/"results381iam.json"


def forecast(events):
    opens = [SessionHistory() for _ in VIEWS]
    actors = [ChannelHistory() for _ in VIEWS]
    for stamp,group in groupby(events,key=lambda e:e[0]):
        bucket=list(group)
        # One answer for each actor and channel. All 5 rules ignore other
        # features, including device. latest_open in 375 is device-independent.
        observed = sorted({(x[1],x[6]) for x in bucket})
        answers = {}
        for u,source in observed:
            values = []
            for h,j in zip(opens,actors,strict=True):
                x = h.predict(stamp,u,("","",""))
                p,r = j.predict(stamp,u,source)
                base = x.latest_open
                fallback = base if x.candidates else r
                consensus = base if base==p else None
                values.append((base,p,r,fallback,consensus,x.candidates))
            answers[u,source]=tuple(values)
        for row in bucket:
            yield answers[row[1],row[6]]
        # Drop from history only. Every target remains in the denominator.
        for mode,h,j in zip(VIEWS,opens,actors,strict=True):
            batch=bucket
            if mode=="no_end":
                batch=[e for e in bucket if e[3] not in old.CLOSE]
            if ((mode=="loss" and stamp%32<4) or (mode=="outage" and stamp%480<60)):
                batch=[]
            h.ingest(stamp,[(u,k,a,b,d) for _,u,k,a,b,d,_ in batch])
            j.ingest(stamp,[(u,k,a,b,ch) for _,u,k,a,b,_,ch in batch])


def annotate(events):
    """Evaluation-only groups. Current and future keys never enter forecast."""
    opened,ended,active_by = {},set(),defaultdict(set)
    earlier = defaultdict(set)
    for stamp,group in groupby(events,key=lambda e:e[0]):
        bucket=list(group)
        start={(u,k) for _,u,k,a,o,_,_ in bucket if a=="log_in" and not o}
        finish={(u,k) for _,u,k,a,o,_,_ in bucket if a in old.CLOSE and not o}
        loggers={u for u,k in start}
        for _,u,k,a,o,_,ch in bucket:
            if a=="log_in":
                yield None
                continue
            key=u,k
            tags=["all","early" if stamp<old.SPLIT else "late","source_"+ch,
                  "exit" if a in old.CLOSE and not o else "other"]
            if u in loggers:
                tags.append("same_second")
            if a=="flag_session_mismatch":
                tags.append("context_warning")
            if key in opened:
                tags.append("available")
                if ch not in opened[key]:
                    tags.append("across_channel")
            else:
                tags.extend(["unavailable","miss_source_"+ch])
                kind = ("closed" if key in ended else
                        "simultaneous" if key in start else
                        "other_actor_open" if active_by.get(k) else
                        "same_channel_prior" if ch in earlier.get(key,()) else
                        "other_channel_prior" if key in earlier else
                        "first_for_actor")
                tags.append("miss_"+kind)
                if ch in earlier.get(key,()):
                    tags.append("any_prior_here")
                    if ch=="provisioning_api":
                        tags.append("provision_prior")
                        if key not in ended and key not in start:
                            tags.append("provision_no_start")
            yield tags
        for key in finish-start:
            opened.pop(key,None)
            ended.add(key)
            active_by[key[1]].discard(key[0])
        for key in start:
            opened[key]=set()
            ended.discard(key)
            active_by[key[1]].add(key[0])
        for _,u,k,a,_,_,ch in bucket:
            earlier[u,k].add(ch)
            if a=="log_in" and (u,k) in start:
                opened[u,k].add(ch)


def measure(events,answers):
    table={}
    for tags,e,forecasts in zip(annotate(events),events,answers,strict=True):
        if tags is None:
            continue
        actor,key=e[1:3]
        if forecasts[0][-1]>1:
            tags.extend(["multiple",tags[1]+"_multiple"])
        encoded = tuple((3*i+(2 if k is None else int(k!=key)))
                        for i,k in enumerate(value for arm in forecasts for value in arm[:-1]))
        for tag in tags:
            counts=table.setdefault(tag,{}).get(actor)
            if counts is None:
                counts=table[tag][actor]=[0]*(3*len(METHODS)*len(VIEWS))
            for ix in encoded:
                counts[ix]+=1
    out={}
    for tag,stats in table.items():
        total=sum(sum(c[:3]) for c in stats.values())
        row=dict(n=total,actors=len(stats))
        base=[sum(col) for col in zip(*stats.values(),strict=True)]
        for vi,view in enumerate(VIEWS):
            for mi,method in enumerate(METHODS):
                index = 3*(vi*len(METHODS)+mi)
                triples = [c[index:index+3] for c in stats.values()]
                rates = [[t[j]/sum(t) for t in triples] for j in (0,1)]
                observed=base[index:index+3]
                old.check(sum(observed)==total,"incorrect group")
                row[view+"/"+method] = dict(counts=observed,
                    person_means=[round(sum(s)/len(s),8) for s in rates],
                    persons_passing=sum(5*c>=4*(c+w+u) and 20*w<=c+w+u for c,w,u in triples))
        out[tag]=row
    old.check(sum(out.get("miss_"+g,{}).get("n",0) for g in MISSES)==out["unavailable"]["n"],
              "miss partition")
    return out


def check_pinned(result):
    earlier=json.loads((HERE/"results375.json").read_bytes())
    for name,item in earlier["by"].items():
        view,tag=name.split("/")
        row=result[tag]
        old.check((row["n"],row["actors"])==(item["n"],item["actors"]),"inconsistent cohort")
        counts=[item.get("latest_open_"+label,0) for label in ("correct","wrong","unknown")]
        old.check(row[view+"/last_open"]["counts"]==counts,"different baseline")
    old.check(result["provision_prior"]["n"]>=209394 and
              result["provision_no_start"]["n"]>=208920,"prior bounds violated")


def save(path,data):
    with path.open("x", encoding="utf-8",newline="\n") as f:
        json.dump(data,f,sort_keys=True,indent=1)
        f.write("\n")


if __name__=="__main__":
    flag, = sys.argv[1:]
    old.check(flag in ("--seal","--score","--verify"),"invalid mode")
    if flag=="--seal":
        old.check(not SEAL.exists() and not RESULTS.exists(), "preserve old")
    else:
        old.check(SEAL.is_file() and json.loads(old.git("show","HEAD:./"+SEAL.name))==
                  json.loads(SEAL.read_bytes()),"commit before scoring")
    data,meta=old.fetch()
    earlier = json.loads((HERE/"seal375.json").read_bytes())
    old.check(earlier["source"]==meta["sha256"] and old.digest(data)==earlier["reference"],
              "different IAM reference")
    answers=list(forecast(data))
    seal=dict(reference=earlier["reference"],predicted=old.digest(answers),
              source=meta["sha256"],n=len(answers))
    if flag=="--seal":
        save(SEAL,seal)
    else:
        old.check(seal==json.loads(SEAL.read_bytes()),"changed prediction")
        result=measure(data,answers)
        check_pinned(result)
        output=dict(order=["correct","wrong","unknown"],seal=seal,groups=result)
        if flag=="--score":
            save(RESULTS,output)
        else:
            old.check(output==json.loads(RESULTS.read_bytes()), "changed aggregate")
    print(seal)
