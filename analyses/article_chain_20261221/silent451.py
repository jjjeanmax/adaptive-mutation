"""Passive archive coverage and exact finite-channel observation bounds."""
from bisect import bisect_left
from collections import Counter, defaultdict
from fractions import Fraction as F
from itertools import product
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture402 as c
from capture402 import require

EPS = F(1,20)


def archive():
    totals = defaultdict(Counter)
    n = 0
    for name,_,row,_ in c.inputs(False):
        n += 1
        end = row["observation_end_s"]
        seq = row["truth"]
        directs = c.ref.direct(row)
        labels = c.ref.compatibility(directs,row["clients"])
        clients = sorted(e["time_s"] for e in row["clients"] if e["actor"]=="agent")
        starts = sorted(e["time_s"]-e["latency_ms"]/1000 for e in row["clients"]
                        if e["actor"]=="agent")
        replies = sorted(e["time_s"] for e in row["clients"] if e["actor"]=="legit")
        ep = sorted(e["ended_s"] for e in row.get("episodes",[]))
        events = sorted((e["received_s"],e["source"]) for e in row["events"])
        times = [t for t,_ in events]
        changes = sorted(m["received_s"] for m in row["mutations"])
        for j,state in enumerate(seq[1:],1):
            t = state["time_s"]
            if t>=end or state["state"]:
                continue
            require(seq[j-1]["state"]>0 and state["reason"]=="agent_stopped")
            z = min(t+.25,end,seq[j+1]["time_s"] if j+1<len(seq) else end)
            require(t<z)
            def count(s):
                return bisect_left(s,z)-bisect_left(s,t)
            require(count(clients)==count(starts)==0)
            calls = [i for i,e in directs.items() if t<=e["received_s"]<z]
            require(all(labels[i][0]=="legit" for i in calls))
            sources = Counter(k for _,k in events[bisect_left(times,t):bisect_left(times,z)])
            require(set(sources)<={"http","auth","flow"})
            fields = Counter(windows=1,full=int(z==t+.25),
                             direct=len(calls),with_direct=int(bool(calls)),
                             with_reply=int(count(replies)>0),
                             mutations=count(changes),episode_marks=count(ep),
                             visible=sum(sources.values())+count(changes))
            for k,v in sources.items():
                fields[k] += v
                fields["with_"+k] += 1
            fields["with_all"] = int(len(sources)==3)
            fields["with_any"] = int(fields["visible"]>0)
            totals[name].update(fields)
            totals["all"].update(fields)
    allrows = totals["all"]
    require(n==276 and allrows["windows"]==809 and allrows["full"]==799)
    require(allrows["with_direct"]==807 and allrows["with_reply"]==808)
    require(allrows["episode_marks"]==790 and allrows["direct"]==4295)
    return dict(records=n,rows=totals)


def exact(p,x,y,z):
    # p none, x parent only, y children only, z both. On visible contradiction
    # reporting a stop cannot improve the objective. Always report on both facts.
    require(min(p,x,y,z)>=0 and p+x+y+z==1)
    # a,b,c are unconditional stop-decision masses in the three partial cells.
    # Given c, the joint optimum is piecewise linear at the enumerated corners.
    corners = {F(0),min(p,EPS)}
    corners.update(EPS-u for u in (x,y) if 0<=EPS-u<=min(p,EPS))
    best = max((z+c+min(x,EPS-c)+min(y,EPS-c),c) for c in corners)
    upper = min(F(1),z+2*EPS,z+x+EPS,z+y+EPS)
    require(best[0]==upper)
    c = min(p,max(F(0),EPS-max(x,y)))
    a,b = min(x,EPS-c),min(y,EPS-c)
    weights = [q/r if r else F(0) for q,r in zip((c,a,b,z),(p,x,y,z))]
    probs = []
    for r,s in product((1,0),repeat=2):
        hit = F(0)
        for i,(mr,ms) in enumerate(((0,0),(1,0),(0,1),(1,1))):
            if (mr and not r) or (ms and not s):
                continue
            hit += (p,x,y,z)[i]*weights[i]
        probs.append(hit)
    require(probs[0]==upper and max(probs[1:])<=EPS and min(probs)>=0)
    return dict(law=list(map(str,(p,x,y,z))),rule=list(map(str,weights)),
                hit=list(map(str,probs)),upper=str(upper),passes=upper>=F(4,5))


def audit():
    # Exhaustive simplex of delivery frequencies, including zero and extremes.
    count = 0
    for p in range(21):
        for x in range(21-p):
            for y in range(21-p-x):
                exact(F(p,20),F(x,20),F(y,20),F(20-p-x-y,20))
                count += 1
    require(count==1771)
    t = F(21,25)
    joint = dict(no_channel=F(0),opposite=2*t-1,independent=t*t,common=t)
    laws = {"no_channel":exact(F(1),F(0),F(0),F(0))}
    for label,z in joint.items():
        if label=="no_channel":
            continue
        laws[label]=exact(1-2*t+z,t-z,t-z,z)
    return dict(coverage=archive(),laws=laws,checked=count)


if __name__=="__main__":
    require(sys.argv[1:] in (["--verify"],["--collect"]))
    doc = audit()
    target = HERE/"silent451.json"
    if sys.argv[1]=="--collect":
        with target.open("x",encoding="utf-8",newline="\n") as out:
            json.dump(doc,out,sort_keys=True,indent=1)
            out.write("\n")
    require(doc==json.loads(target.read_bytes()))
    print(doc["coverage"]["rows"]["all"])
    print({k:v["upper"] for k,v in doc["laws"].items()})
