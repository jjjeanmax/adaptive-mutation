"""Audit 318C against paired controls and fixed masks; no estimator import."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from score318b import need, load, describe, CASES, ARMS


def summary(rows):
    a,b = (describe([r[i] for r in rows]) for i in (0,1))
    pairs = {}
    for field in ("timely","strict","whole"):
        pairs[field] = [[0,0],[0,0]]
        for x,y in rows:
            flags = [int(row[field] and 1<<row["role"]==row["masks"][2]) for row in (x,y)]
            pairs[field][flags[0]][flags[1]]+=1
    return dict(base=a,fast=b,pairs=pairs)


def run():
    measurements = load("records318c.zb64")
    truth = load("outcomes318c.zb64")
    need(truth["records"]==sha256((HERE/"records318c.zb64").read_bytes()).hexdigest())
    for name,pin in measurements["pins"].items():
        folder = HERE if not name.startswith("phase_") else HERE.parents[1]/"experiments"/"article2-attack-state-lab-v02"
        need(sha256((folder/name).read_bytes().replace(b"\r\n",b"\n")).hexdigest()==pin)
    old = {(s,v):(case,n,b,p,col,share,allow,row[-2],row[-1]) for
           s,v,case,n,b,p,col,share,allow,*row in load("outcomes318b.zb64")["rows"]}
    actual = {(s,v):tuple(rest) for s,v,*rest in truth["rows"]}
    need(actual==old and len(actual)==len(truth["rows"])==4032)
    result = defaultdict(list)
    design = defaultdict(set)
    prev,roles = {},{}
    counts = Counter()
    end = 0
    for s,v,order,bare,standard,quick in measurements["rows"]:
        case,n,b,p,col,share,allow,first,extra = actual.pop((s,v))
        need(prev.get(s,0)+1==v and b==(v-1)//24)
        prev[s] = v
        need(sorted(order)==[0,1,2])
        counts["".join(map(str,order))]+=1
        for arm in order:
            o,t,u,e = (bare,standard,quick)[arm][:4]
            need(end<=o<=t<u<e)
            end=e
        need(standard[-2:]==quick[-2:])
        design[case,n,b].add((p,col,share,allow))
        kind = (3,5)[col]
        together = (extra is not None)
        need((together!=share)==(case=="changed") and (not together or extra==first))
        purpose = together and (case=="authorized" or (case!="error" and not allow))
        role = kind if purpose else 0
        change = s in roles and roles[s]!=role
        roles[s] = role
        unavailable = case in ("incomplete","lost","foreign")
        alarm = share and not allow
        target = ([63]*5 if unavailable else
                  [1 if p==kind else 1<<kind,1<<kind if share else 1,1<<kind if alarm else 1,
                   (1<<kind)|1 if share else 1,63])
        pair=[]
        for i,vector in enumerate((standard,quick)):
            pre,start,use,done,sent,got,reg,masks,flag = vector
            need(start<=sent<=got<=reg<=use and masks==target and flag==(-1 if unavailable else int(alarm)))
            timely = sent<got and reg<min(start+250000000,use)
            strict = timely and reg-start<bare[2]-bare[1]
            whole = strict and reg-pre<min(250000000,bare[2]-bare[0])
            counts["tie"+str(i)]+=int(sent==got)
            pair.append(dict(role=role,masks=masks,flag=flag,kind=kind,transition=change,
                             timely=timely,strict=strict,whole=whole,
                             violation=together and not allow,lead=use-reg,delay=reg-start,
                             total=reg-pre,bare=bare[2]-bare[1]))
        result[case,n].append(pair)
    need(not actual and len(design)==14*12 and all(a==ARMS for a in design.values()))
    scores = {c:{str(n):summary(result[c,n]) for n in (40,2000)} for c in CASES}
    scores.update(counts=dict(counts),sha256={p:sha256((HERE/p).read_bytes()).hexdigest()
                  for p in ("records318c.zb64","outcomes318c.zb64","outcomes318b.zb64")})
    outfile = HERE/"scores318c.json"
    payload = json.dumps(scores,sort_keys=True,separators=(",",":"))+"\n"
    if outfile.exists():
        need(outfile.read_text("utf8")==payload)
    else:
        with outfile.open("x", encoding="utf-8",newline="\n") as f:
            f.write(payload)
    print(counts)
    for c in ("regular","changed","authorized","error"):
        for n in ("40","2000"):
            score = scores[c][n]
            print(c,n,score["pairs"]["whole"],score["pairs"]["strict"],
                  [score[i]["total_ns"][1] for i in ("base","fast")])


if __name__=="__main__":
    run()
