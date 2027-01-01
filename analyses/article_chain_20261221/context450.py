"""450. Exact collisions before an operation for a client with known identity."""
from collections import Counter, defaultdict
from bisect import bisect_left
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from cadence366c import cases, selected, tracks, ref, require
from score366c import labelled
from capture449 import notice
from capture449d import additional
from routine448 import cases as routine

DEPTHS = (2,3,4,5,7,20)
MODES = ("kind","reuse","current","complete")
RETRY = (("G",200,False),("O",401,False),("O",401,False))


def positions():
    compact = selected()
    n = skipped = 0
    for row in cases():
        lines, omitted = tracks(row)
        if len(lines)!=2:
            continue
        n += 1
        skipped += omitted
        truth,_ = labelled(row,compact[row["run_id"]],lines)
        live = ref.direct(row)
        known = {i for line in lines for i,*_ in line}
        gaps = sorted(r["received_s"] for i,r in live.items()
                      if i not in known and r["received_s"]<row["observation_end_s"])
        require(len(gaps)==omitted)
        for lane,line in enumerate(lines):
            history = []
            seen = set()
            last = None
            for i,_,_,op,code in line:
                r = live[i]
                t = r["received_s"]
                pos = bisect_left(gaps,t)
                start = gaps[pos-1] if pos else -1
                route = r["target"],r["method"],r["path"]
                other, q, tags = truth[i]
                require(other==lane)
                if op in "OCD":
                    # Announce the key before appending the current result.
                    yield op,route,tuple(history[-20:]),start,(route in seen,route==last),q,"transition" in tags
                history.append(((op,code,notice(row,r)),route,t))
                if op=="O" and code==200:
                    seen.clear()
                    last = None
                if op in "CD" and code==200:
                    seen.add(route)
                    last = route
    require(n==30 and skipped==296)


def local():
    groups = []
    for tag,_,audit,_ in routine():
        groups.append((0 if tag=="twice" else None,audit))
    for n,audit in additional():
        groups.append((n,audit))
    require(len(groups)==288)
    for n,audit in groups:
        hist = []
        for lane,op,code,k in audit:
            if lane:
                continue
            probe = k==n and (op=="O" and code==200 or op in "CD")
            if op in "OCD":
                yield op,tuple(hist),str(n) if probe else None
            hist.append((op,code,False))


def index(rows,k,mode,continuous):
    cells = defaultdict(Counter)
    changes = defaultdict(Counter)
    for op,route,history,start,reuse,q,changed in rows:
        recent = history[-k:]
        # Drop a position whenever an omitted registration could be
        # inside its suffix, including a truncated start of a client.
        if continuous and start>=0 and (len(recent)<k or recent[0][2]<=start):
            continue
        past = tuple(a if mode!="complete" else (a,b) for a,b,_ in recent)
        extra = () if mode=="kind" else reuse if mode=="reuse" else route
        key = op,past,extra
        cells[key][q] += 1
        changes[key][q] += int(changed)
    out = {}
    for op in "OCD":
        keys = [x for x in cells if x[0]==op]
        mixed = [x for x in keys if len(cells[x])>1]
        phases = {str(q):sum(cells[x][q] for x in mixed) for q in range(6)}
        transitions = {str(q):sum(changes[x][q] for x in mixed) for q in range(6)}
        n = sum(cells[x].total() for x in keys)
        support = sum(cells[x].total()==1 for x in keys)
        upper = sum(max(cells[x].values()) for x in keys)
        require(n>=upper>=n-sum(phases.values()))
        out[op] = dict(n=n,distinct=len(keys),unique_positions=support,
                       mixed=len(mixed),conflicted=phases,transitions=transitions,
                       best_single=upper)
    return cells,out


def crossed(cells, controls,k):
    counts = defaultdict(Counter)
    unique = defaultdict(set)
    collisions = defaultdict(set)
    for op,history,n in controls:
        key = op,history[-k:],()
        masks = cells.get(key,{})
        conflict = any(q for q in masks)
        for tag in (("all",n) if n is not None else ("all",)):
            label = tag+"_"+op
            unique[label].add(key)
            counts[label]["n"] += 1
            counts[label]["seen"] += int(bool(masks))
            counts[label]["conflict"] += int(conflict)
            if conflict:
                collisions[label].add(key)
    out = {}
    for label,v in counts.items():
        labels = Counter()
        for key in collisions[label]:
            labels.update(cells[key])
        out[label] = dict(**v,keys=len(unique[label]),matched_keys=len(collisions[label]),
                          archived={str(q):labels[q] for q in range(6)})
        if not label.startswith("all"):
            require(v["n"]==(24 if label.endswith("O") else 12))
    require(len(out)==15)
    return out


def closed_blocks():
    """Each ambiguous pair adds a completion to each lane, with a known status."""
    from cadence366c import a
    blocks = same = eligible = late = 0
    cells = {k:defaultdict(Counter) for k in (3,4,7)}
    compact = selected()
    for row in cases():
        lines,_ = tracks(row)
        if len(lines)!=2:
            continue
        truth,_ = labelled(row,compact[row["run_id"]],lines)
        ev = ref.direct(row)
        seq = sorted([(r["received_s"],i,r["status"]) for i,r in ev.items()]+
                     [(r["time_s"],-1,r["actor"]) for r in row["clients"]])
        hist = [[],[]]
        def record(i):
            r = ev[i]
            return a.operation((r["target"],r["method"],None,r["path"])),r["status"],notice(row,r)
        s = 0
        while s<len(seq):
            t,i,v = seq[s]
            s += 1
            if t>=row["observation_end_s"]:
                break
            if i==-1:
                continue
            if i in truth:
                side,q,_ = truth[i]
                history = hist[side]
                op = record(i)[0]
                if op in "OCD":
                    for k,table in cells.items():
                        table[op,tuple(history[-k:])][q] += 1
                history.append((record(i),))
                eligible+=1
                continue
            (_,j,w),(tb,b,actor),(tc,c,other) = seq[s:s+3]
            require(j!=-1 and j not in truth and w==v and b==c==-1 and actor!=other)
            require(seq[s][0]<row["observation_end_s"])
            s+=3
            # This block ends before the next registration on either lane.
            if s<len(seq):
                require(tc<seq[s][0])
            late += tc>=row["observation_end_s"]
            candidates = tuple(sorted(set((record(i),record(j)))))
            for history in hist:
                history.append(candidates)
            blocks+=1
            same+=len(candidates)==1
    require(blocks==148 and eligible==25134)
    scores = {}
    for k,t in cells.items():
        scores[str(k)] = {}
        for op in "OCD":
            rows = [v for (u,_),v in t.items() if u==op]
            bad = [v for v in rows if len(v)>1]
            scores[str(k)][op] = dict(n=sum(v.total() for v in rows),
                mixed=len(bad),conflicted=sum(v.total() for v in bad),
                best_single=sum(max(v.values()) for v in rows))
    return dict(blocks=blocks,same=same,late=late,scores=scores)


def audit():
    rows,controls = list(positions()),list(local())
    require(Counter(x[0] for x in rows)=={"O":6025,"C":4261,"D":2085})
    grouped = Counter()
    for op,_,hist,_,_,q,change in rows:
        if op=="O" and tuple(x[0] for x in hist[-3:])==RETRY:
            grouped[str(q)] += 1
    require(grouped=={"2":85})
    results,local_matches = {},{}
    for k in DEPTHS:
        for continuous in (False,True):
            group = ("clean" if continuous else "all")+"_"+str(k)
            results[group] = {}
            for mode in MODES:
                cells,res = index(rows,k,mode,continuous)
                results[group][mode] = res
                if mode=="kind":
                    local_matches[group] = crossed(cells,controls,k)
            for op in "OCD":
                def values(m):
                    return results[group][m][op]
                for a,b in (("kind","reuse"),("kind","current"),("current","complete")):
                    require(values(a)["n"]==values(b)["n"])
                    require(values(a)["best_single"]<=values(b)["best_single"])
                    require(sum(values(a)["conflicted"].values())>=sum(values(b)["conflicted"].values()))
    return dict(retry=grouped,r06=results,local=local_matches,blocks=closed_blocks())


if __name__=="__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"]))
    doc = audit()
    path = HERE/"context450.json"
    if sys.argv[1]=="--collect":
        with path.open("x", encoding="utf-8",newline="\n") as f:
            json.dump(doc,f,indent=1,sort_keys=True)
            f.write("\n")
    require(doc==json.loads(path.read_text(encoding="utf-8")))
    for name in ("all_4","clean_4","clean_5"):
        print(name,doc["r06"][name]["complete"]["O"],doc["local"][name]["1_O"])
