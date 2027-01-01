"""Bounds for status-dependent stop alarms on the same client. Archive-only."""
from bisect import bisect_left
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture402 import inputs, require

MS = 10**6
LIMIT = 250*MS
COUNT = [809,1049,628,358,191,81]


def samples():
    records = 0
    data = []
    for src,_,row,_ in inputs(False):
        records += 1
        end = round(row["observation_end_s"]*10**9)
        calls = sorted((round(e["time_s"]*10**9),round(e["latency_ms"]*MS),e["status"])
                       for e in row["clients"] if e["actor"]=="agent")
        phases = [(round(e["time_s"]*10**9),e["state"]) for e in row["truth"]
                  if e["time_s"]<row["observation_end_s"]]
        require(phases[0][1]==0 and all(a<b and q!=r for (a,q),(b,r)
                                               in zip(phases,phases[1:])))
        require(all(a<b-d for (a,_,_),(b,d,_) in zip(calls,calls[1:])))
        require(all(d>0 for _,d,_ in calls))
        if calls:
            data.append((src,end,calls,phases))
        else:
            require(len(phases)==1)
    require(records==276)
    return data


def profile(data,scale,loss,starts):
    """Emit the available history at each return. Score only after generation."""
    events = []
    for src,end,calls,phases in data:
        visible = [e for j,e in enumerate(calls,1) if not loss or j%10]
        # Independent client-start channel, including calls with a missing status.
        cancel = [t-d for t,d,_ in calls] if starts else [t for t,_,_ in visible]
        histories = []
        last = ()
        for t,_,status in visible:
            if t>=end:
                continue
            last = (*last,status)[-7:]
            i = bisect_left(cancel,t+1)
            until = min(end,cancel[i]) if i<len(cancel) else end
            require(until>t)
            histories.append((scale*t,scale*until,last))
        events.append((src,histories,[(scale*t,q) for t,q in phases]+[(scale*end,-1)]))
    return events


def evidence(events):
    stops,active = [],[]
    queries,miss = Counter(),Counter()
    for src,histories,ph in events:
        times = [u for u,_,_ in histories]
        for j,(t,q) in enumerate(ph[1:-1],1):
            end = ph[j+1][0]
            cut = min(t+LIMIT,end)
            start = bisect_left(times,t)
            if q==0:
                require(bisect_left(times,cut)==start)
                if not start or histories[start-1][1]<=t:
                    miss[src]+=1
                    continue
                u,v,h = histories[start-1]
                hi = min(v,cut)-u
                require(t-u<hi)
                stops.append((src,h,t-u,hi))
            else:
                gaps = {}
                # Match only after a return in this same phase. Ignore all
                # cross-phase false positives here, making the bound optimistic.
                for u,v,h in histories[start:bisect_left(times,end)]:
                    gaps[h] = max(gaps.get(h,0),min(v,end)-u)
                active.append((src,q,gaps))
                queries[q]+=1
    require(len(stops)+sum(miss.values())==809)
    require([queries[q] for q in range(1,6)]==COUNT[1:])
    return stops,active,miss


def control(events,delay):
    good = 0
    wrong = Counter()
    fired = 0
    for src,histories,ph in events:
        alarms = [u+delay for u,v,_ in histories if u+delay<v]
        for j,(t,q) in enumerate(ph[1:-1],1):
            end = ph[j+1][0]
            a = bisect_left(alarms,t)
            b = bisect_left(alarms,end if q else min(t+LIMIT,end))
            if q:
                wrong[q] += int(b>a)
                fired += b-a
            else:
                good += int(b>a)
    return dict(h=good,early=[wrong[q] for q in range(1,6)],signals=fired)


def bound(stops,active,depth):
    from scipy.sparse import csr_matrix
    from scipy.sparse.csgraph import maximum_bipartite_matching
    supply = defaultdict(list)
    for i,(src,q,gaps) in enumerate(active):
        maximum = {}
        for history,age in gaps.items():
            key = history[-depth:]
            maximum[key] = max(maximum.get(key,0),age)
        for key,age in maximum.items():
            supply[src,key].append((i,age))
    indices,pointers = [],[0]
    for src,h,lo,hi in stops:
        indices.extend(i for i,age in supply[src,h[-depth:]] if age>=hi)
        pointers.append(len(indices))
    graph = csr_matrix(([1]*len(indices),indices,pointers),shape=(len(stops),len(active)))
    matched = maximum_bipartite_matching(graph,perm_type="column")
    require(len(matched)==len(stops))
    paired = Counter()
    taken = set()
    for j,k in enumerate(matched):
        if k<0:
            continue
        require(k not in taken)
        taken.add(k)
        src,h,lo,hi = stops[j]
        name,q,gaps = active[k]
        require(name==src and any(y[-depth:]==h[-depth:] and age>=hi for y,age in gaps.items()))
        paired[q]+=1
    allowance = sum(min(paired[q],COUNT[q]//20) for q in range(1,6))
    # Bound using all phase budgets too, independent of maximum matching tie breaks.
    total = sum(n//20 for n in COUNT[1:])
    upper = min(len(stops),len(stops)-len(taken)+total)
    require(len(stops)-len(taken)+allowance<=upper)
    return dict(edges=len(indices),pairs=len(taken),upper=upper,
                covered=sum(a<b for a,b in zip(pointers,pointers[1:])))


def audit():
    data = samples()
    results={}
    for scale in (1,2):
        for loss in (False,True):
            for starts in (False,True):
                e = profile(data,scale,loss,starts)
                s,a,m = evidence(e)
                now = control(e,200*MS)
                key = str(scale)+("/drop" if loss else "/clean")+("/start" if starts else "/return")
                results[key] = dict(available=len(s),cancelled=dict(m),timer200=now,
                                    depths={str(k):bound(s,a,k) for k in (1,3,7)})
    return dict(intervals=COUNT,required=(COUNT[0]*4+4)//5,budgets=[n//20 for n in COUNT[1:]],
                results=results)


if __name__=="__main__":
    require(sys.argv[1:] in (["--verify"],["--collect"]))
    doc = audit()
    path = HERE/"silent450.json"
    if sys.argv[1]=="--collect":
        with path.open("x",encoding="utf-8",newline="\n") as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write("\n")
    require(doc==json.loads(path.read_bytes()))
    for key,v in doc["results"].items():
        print(key,v["available"],v["timer200"],[(k,x["pairs"],x["upper"]) for k,x in v["depths"].items()])
