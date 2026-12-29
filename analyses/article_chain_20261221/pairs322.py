"""Post-hoc sensitivity to pair selection. No collection or training. ROOT [--write]."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score322 as s
import verify322t as audit

OUT = HERE/"pairs322.json"


def by_rank(refs,successful):
    groups = defaultdict(lambda: ([],[]))
    for j,row in enumerate(refs):
        target,path,method,status,_ = row[8]
        if (row[3] in (0,3) and method=="GET" and path.startswith("/items/")
                and (not successful or status==200)):
            groups[target,path][int(row[3]==3)].append(j)
    return {(x,y) for left,right in groups.values() for x,y in zip(left,right)}


def deadlines(i,logs,cuts,prev,visible):
    shared = [audit.LIMIT]*len(logs[i,"clean"])
    local = {}
    for mode in s.MODES:
        earlier = dict(zip(visible,prev[i,mode],strict=True))
        bounds = []
        for j,r in enumerate(logs[i,mode]):
            cut = min(cuts[i,mode][j],*r[:4],*earlier.get(j,())[:4])
            bounds.append(cut)
            shared[j] = min(shared[j],cut)
        local[mode] = bounds
    return local,shared


def run(root):
    raw,logs = s.sealed()
    prev = audit.previous.decode()
    cuts = audit.previous.deadlines({i:len(logs[i,"clean"]) for i in s.FULL})
    groups = defaultdict(Counter)
    deficits = defaultdict(Counter)
    for i,(refs,edges,_,views) in enumerate(s.metadata(root)):
        inside = {(x,y) for q,x,y,t in edges if q==3}
        success = by_rank(refs,True)
        categories = dict(inside=inside,success=success,any_result=by_rank(refs,False),
                          overlap=inside & success)
        if i in s.FULL:
            visible = [j for j,t in enumerate(refs) if t[8][1:4]!=("/session","POST",200)]
            local,shared = deadlines(i,logs,cuts,prev,visible)
        for mode in s.MODES:
            masks = s.cap.unpack(raw[f"{i}/{mode}"])[::2]
            if i in s.FULL:
                rows = logs[i,mode]
                flags = [audit.flags(r,q,b,c) for r,q,b,c in zip(
                    rows,views["primary"],local[mode],shared,strict=True)]
                for q in range(6):
                    ids = [j for j,x in enumerate(views["primary"]) if x==q]
                    need = (4*len(ids)+4)//5
                    hit = sum(flags[j]["strict"] for j in ids)
                    # Counterfactual upper bound with instantaneous delivery after issue.
                    upper = sum(flags[j]["correct"] and rows[j][5]<min(
                        audit.LIMIT,local[mode][j],rows[j][9]) for j in ids)
                    deficits[str(q)].update(n=len(ids),hit=hit,upper=upper,
                        missing=max(0,need-hit),missing_at_issue=max(0,need-upper),
                        failures=hit<need,failures_at_issue=upper<need)
            for name,cases in categories.items():
                for x,y in cases:
                    s.check(refs[x][3]==0 and refs[y][3]==3 and refs[x][8][:3]==refs[y][8][:3])
                    hit = masks[x]==1 and masks[y]==8
                    positive = all(refs[j][0]<refs[j][1] for j in (x,y))
                    sample = dict(n=1,correct=hit,positive=positive,both=positive and hit,
                                  excluded=not (masks[x]&1 and masks[y]&8),
                                  clean_n=mode=="clean",clean_correct=mode=="clean" and hit)
                    groups[name+"/all"].update(sample)
                    if i in s.FULL:
                        timed = groups[name+"/timed"]
                        timed.update(sample)
                        for method in ("strict","common"):
                            timely = all(flags[j][method] for j in (x,y))
                            window = all(rows[j][8]*10**12<refs[j][1]-refs[j][0] for j in (x,y))
                            timed.update({method:timely,method+"_window":timely and window})
    s.check(groups["inside/all"]["correct"]==46 and groups["success/all"]["correct"]==533)
    s.check(sum(g["hit"] for g in deficits.values())==92700)
    return dict(pairs=groups,per_phase=deficits)


if __name__=="__main__":
    data = run(Path(sys.argv[1]))
    report = json.dumps(data,sort_keys=True,indent=2)+"\n"
    if sys.argv[2:]==["--write"]:
        with OUT.open("x",encoding="utf-8",newline="\n") as f:
            f.write(report)
    else:
        s.check(len(sys.argv)==2 and OUT.read_bytes()==report.encode())
    print(report)
