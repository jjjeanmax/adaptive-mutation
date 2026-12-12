"""Causal scores for scoped public HTTP observations. No truth fields or user inputs to the server."""
import math
import json
from hashlib import sha256
from pathlib import Path

MS=1000000
ROUTES=("index","report")
NAMES=("old_point","old_selective","old_policy","recent","majority","receipt_point","receipt_policy","dual_point","dual_policy")
OLD_HASH="02238875d7d495464ca91dbaf1de961bda9b061b1a4e57c79fa5879e9a88c52e"


def load_old():
    raw=Path(__file__).with_name("v021.json").read_bytes()
    if sha256(raw).hexdigest()!=OLD_HASH:
        raise ValueError("Frozen old model mismatch")
    return json.loads(raw)


def extract(polls, events, sid, tick):
    # Caller validates observation epoch/session first. Exclude future items before inspection.
    history=[p for p in polls if p["kind"] in ("ok","error") and p["installed"]<tick]
    null={"reason":"no_poll","features":None}
    if not history:
        return null
    latest=history[-1]
    if latest["kind"]!="ok" or tick-latest["installed"]>125*MS:
        return dict(null,reason="poll_failed" if latest["kind"]!="ok" else "poll_stale")
    live=[e for e in events if e["received_ns"]<tick and e["sid"]==sid]
    if any(e["seq"]>latest["watermark"] or e["server_journal_ns"]>e["received_ns"] or e["route"] not in ROUTES for e in live):
        return dict(null,reason="source_invalid")
    old=[];rc=[];dual=[]
    for route in ROUTES:
        same=[e for e in live if e["route"]==route]
        rx=sorted((tick-e["received_ns"])/MS for e in same)
        occ=sorted((tick-e["server_journal_ns"])/MS for e in same)
        def intervals(ages):
            gaps=[ages[j]-ages[j-1] for j in (1,2) if len(ages)>j]
            return [sum(a<=w for a in ages) for w in (50,150,350)]+[min(400,ages[0]) if ages else 400]+[
                int(len(gaps)>0 and 5<=gaps[0]<=37),int(len(gaps)>0 and 130<=gaps[0]<=220),
                int(len(gaps)>1 and 5<=gaps[1]<=37),int(len(gaps)>1 and 130<=gaps[1]<=220),
                sum(a<=45 for a in ages)>=2,sum(a<=95 for a in ages)>=2,
                int(len(ages)>1 and ages[0]<=65 and ages[1]-ages[0]<=40),
                int(len(ages)>1 and ages[0]<=155 and 100<=ages[1]-ages[0]<=235)]
        r,o=intervals(rx),intervals(occ)
        old.extend(r[:4])
        poll_age=(tick-latest["installed"])/MS
        rc.append(r+[poll_age, len(live)])
        dual.append(rc[-1]+o+[(rx[0] if rx else 400)-(occ[0] if occ else 400)])
    return {"reason":None,"features":{"old":old,"receipt":rc,"dual":dual}}


def probs(model, key, features):
    out=[]
    for k,h in enumerate(model["heads"]):
        old=key=="old"
        x=features if old else features[k]
        mu=model["mean"] if old else h["mean"]
        scale=model["scale"] if old else h["scale"]
        if not len(x)==len(mu)==len(scale)==len(h["w"]):
            raise ValueError("feature schema mismatch")
        z=(h["bias"]+sum(w*(a-b)/s for w,a,b,s in zip(h["w"],x,mu,scale)))/h["temperature"]
        out.append(1/(1+math.exp(-max(-700,min(700,z)))))
    return out


def evaluate(snapshot, old, model):
    if snapshot["reason"]:
        return {"p":None,"methods":{n:[None,None] for n in NAMES}}
    f=snapshot["features"]
    p={"old":probs(old,"old",f["old"])}
    for key in ("receipt","dual"):
        p[key]=probs(model[key],key,f[key])
    methods={"recent":[int(f["old"][i]>0) for i in (1,5)],"majority":[0,0]}
    for key,scores in p.items():
        methods[key+"_point"]=[int(v>=.5) for v in scores]
        methods[key+"_policy"]=[int(v>=t) for v,t in zip(scores,model["thresholds"][key])]
    methods["old_selective"]=[int(v>=.5) if max(v,1-v)>=old["threshold"] else None for v in p["old"]]
    return {"p":p,"methods":methods}
