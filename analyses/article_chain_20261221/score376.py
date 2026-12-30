"""Post-seal comparison of late-bound q2 hypotheses with 372."""
from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path

from capture372 import digest, require, ref


def compare(row,record,delay,arms):
    truth=row["truth"]
    times=[e["time_s"] for e in truth]
    horizon=row["observation_end_s"]
    calls=sorted(e["received_s"] for e in ref.direct(row).values())
    hits=[Counter() for _ in arms]
    per=defaultdict(list)
    for t,k,*mask in record:
        at=t+delay/1000
        if at>=horizon:
            continue
        i=bisect_right(times,at)-1
        require(i>=0)
        q=truth[i]["state"] if k else 0
        require(q in (0,1,2))
        if k:
            per[i].append((t,at,mask))
        for c,signal in zip(hits,mask,strict=True):
            c.update(eligible=1,other_lane=int(k==0),other_lane_false=int(k==0 and signal),
                     q0=int(q==0),q0_false=int(q==0 and signal),
                     signals=int(signal),false=int(q!=2 and signal))
    for i,e in enumerate(truth):
        if not i or times[i]>=horizon or e["state"] not in (1,2):
            continue
        if e["state"]==1:
            for a,c in enumerate(hits):
                c.update(q1=1,premature=int(any(m[a] for _,_,m in per[i])))
            continue
        start=times[i]
        end=min(horizon,start+.250,times[i+1] if i+1<len(times) else horizon)
        j=bisect_right(calls,start)
        limit=min(end,calls[j] if j<len(calls) else horizon)
        for a,c in enumerate(hits):
            pair=next(((s,t) for s,t,m in per[i] if m[a] and s>=times[i-1]),None)
            good=bool(pair and pair[1]<end)
            c.update(q2=1,hit=int(good),strict=int(good and pair[1]<limit),
                     early_origin=int(good and pair[0]<start))
    return dict(zip(arms,hits,strict=True))


def evaluate(captured,source,arms):
    out=defaultdict(lambda:defaultdict(Counter))
    for (key,views),row in zip(captured,source,strict=True):
        require(key==digest(row["run_id"]))
        for mode,record in zip(("full","loss"),views,strict=True):
            for delay in (1,30):
                counts=compare(row,record,delay,arms)
                for profile in ("all",row["profile"]):
                    for arm,c in counts.items():
                        out[f"{mode}/{delay}/{profile}"][arm].update(c)
    original=json.loads((Path(__file__).parent/"results372.json").read_text("utf8"))["summary"]
    require(out.keys()==original.keys())
    for name,v in out.items():
        base=original[name]
        r=base["methods"]["direct"]
        t=base["totals"]
        c=v["direct"]
        require(c["hit"]==r["hit"] and c["strict"]==r["strict"] and c["q2"]==t["q2"])
        require(c["q1"]==t["q1"] and c["premature"]==t["q1_with_opportunity"])
        require(c["signals"]==t["visible"] and c["false"]==t["visible"]-t["positive"])
        require(c["q0"]==base["outcomes"].get("0",{}).get("n",0))
        for key in ("hit","strict","premature","false","signals"):
            require(c[key]>=v["prior_open"][key]>=v["sample"][key]>=v["lower"][key]
                    >=v["middle"][key]>=v["upper"][key])
            require(v["sample"][key]>=max(v["depth"][key],v["deformed"][key]))
    return dict(summary=out)
