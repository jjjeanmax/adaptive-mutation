"""Audit only frozen 323B arrays. Run python -I -B verify323b.py after capture.
No live code, policies, outcome calculator, or precomputed scores are imported.
"""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
LIMIT = 250_000_000
POLICIES = range(5)
CASES = range(1,13)
FIELDS = (3,5)
VERSIONS = range(21,41)
SIDES = (0,1)
MONITORED = (1,2,4)
GOALS = frozenset((2,3,5,7,8))
EARLY = frozenset((3,4,6,7,8,11,12))
ACTUAL = frozenset((3,4,5,7,8,11,12))
ALL = frozenset(range(16))


def require(ok,where):
    if not ok:
        raise ValueError(where)


def read(name,n,width):
    raw = (HERE / (name+"323b.json")).read_bytes().replace(b"\r\n",b"\n")
    rows = json.loads(raw)
    require(len(rows)==n and all(len(r)==width for r in rows),name+" schema")
    print(name,len(rows),sha256(raw).hexdigest())
    return rows


def indexed(rows):
    by_key = {(r[0],r[1]):r[2:] for r in rows}
    require(len(rows)==len(by_key) and set(by_key)==set(product(range(1,2401),SIDES)),
            "incomplete worker inventory")
    return by_key


def document(v):
    return [[j,100000*v+13*j+7,(v+3)*(j+17)+11] for j in range(16)]


def check_tables(design,records,outcomes):
    require(set(row[0] for row in design)==set(range(1,2401)),"run inventory")
    require({tuple(row[1:5]) for row in design}==set(product(VERSIONS,FIELDS,CASES,POLICIES)),
            "factorial inventory")
    table = {}
    inputs = {}
    for run,v,field,case,policy,*part in design:
        require(all(len(s)==8 for s in part) and sorted(part[0]+part[1])==list(range(16)),
                "partitions")
        require(inputs.setdefault((v,field,case),part)==part,"different policy inputs")
        clocks = []
        doc = document(v)
        for side in SIDES:
            own,neighbor = part[side],part[1-side]
            swapped = neighbor[:2]+own[2:]
            early = swapped if case in EARLY else own
            actual = swapped if case in ACTUAL else own
            allowed = frozenset(swapped if case in (11,12) else own)
            known = frozenset(swapped if case==11 else own)
            phase = field if case in GOALS else 0
            rec = records[run,side]
            disp,start,ready,sent,got,reg,left,right,send,w,m,broad,limit,ver,worker,reported = rec
            delivered,use,calc,commit,stop,used,saved,body = outcomes[run,side]
            times = (disp,start,ready,sent,got,reg,left,right,send,delivered,use,calc,commit,stop)
            require(all(type(x) is int and x>=0 for x in times),"nonnegative integer times")
            require(disp<=start<=ready<=left<=right<=send<=delivered<=stop,"dispatch and delivery")
            require(len(reported)==8 and frozenset(reported)==known,"known assignment")
            unknown = case in (7,8)
            mismatch = frozenset(early)!=known
            if policy not in MONITORED:
                require((sent,got,reg,m,broad,w,ver,worker)==(0,0,0,0,0,None,None,None),
                        "unobserved policy")
            else:
                require(ready<=sent<=got<=reg<=stop,"registration order")
                if case==7:
                    require(w is None and ver is None and worker is None,"missing report")
                else:
                    require((ver,worker)==(v+int(case==8),side) and len(w)==8 and
                            frozenset(w)==frozenset(early),"waiting rows")
                expected = 63 if unknown else (1<<field if mismatch else 1)
                require(m==expected and broad==(63 if unknown else 1|(1<<field)),
                        "independent phase forecasts")
            match policy:
                case 0:
                    action = False
                case 1:
                    action = not unknown and mismatch
                case 2:
                    action = m in (8,32)
                case 3:
                    action = True
                case 4:
                    action = unknown or mismatch
            require(limit==int(action),"policy")
            transmitted = known if action else ALL
            require(body==[doc[j] for j in sorted(transmitted)],"received body")
            computed = frozenset() if case==9 else transmitted.intersection(actual)
            require(len(used)==len(computed) and frozenset(used)==computed,"consumed positions")
            if used:
                require(0<delivered<=use<=calc<=stop,"use order")
            else:
                require(not (use or calc or commit),"unused but timed")
            values = {} if case==10 else {j:doc[j][1 if field==3 else 2]*(j+2)+v for j in computed}
            require(len(saved)==len(values) and dict(saved)==values,"independent result")
            if values:
                require(calc<=commit<=stop and commit>0,"commit")
            else:
                require(not commit,"unexpected commit")
            clocks.append((disp,left,right))
            key = (v,field,case,policy,side)
            require(key not in table,"duplicate cell")
            table[key] = dict(origin=(disp,start),receipt=delivered,use=use,read=left,send=send,
                sent=sent,got=got,reg=reg,phase=phase,mask=m,wide=broad,action=action,
                allowed=allowed,received=transmitted,body=body,
                target=frozenset(actual[:2]) if case in GOALS else frozenset(),
                used=computed,values=saved,saved=frozenset(values),
                evidence=(side,tuple(reported),tuple(w) if w is not None else None,ver,worker,field))
        require(clocks[0]==clocks[1],"one source read per pair")
    require(len(table)==4800,"cases")
    return table


def effects(row,base):
    target = row["target"]
    retained = base["saved"] & row["allowed"]
    lost = retained-row["saved"]
    require(not target or target<=base["saved"] and target<=base["received"],"control target")
    require(row["saved"]<=base["saved"],"new result in intervention")
    return Counter(n=1,used=bool(row["used"]),committed=bool(row["saved"]),limited=row["action"],
                   exposures=len(row["received"]-row["allowed"]),targets=bool(target),
                   received=bool(target and target<=row["received"]),
                   saved=bool(target and target<=row["saved"]),
                   received_one=len(target&row["received"])==1,saved_one=len(target&row["saved"])==1,
                   assigned=len(retained),lost=len(lost),damaged=bool(lost),
                   routine_rows=len(retained) if not target else 0,
                   routine_lost=len(lost) if not target else 0,
                   routine_saved=not target and bool(retained),
                   routine_damaged=not target and bool(lost),
                   routine_destroyed=not target and bool(lost) and lost==retained)


def clocks(row,base,index):
    before = row["origin"][index]
    paired = base["origin"][index]
    delta = row["reg"]-before
    monotone = before<=row["sent"]<row["got"]<=row["reg"]
    sense = monotone and 0<=delta<LIMIT and row["reg"]<row["read"] and row["reg"]<row["send"]
    timely = sense and delta<base["send"]-paired
    exact = row["mask"]==1<<row["phase"]
    return Counter(n=1,correct=exact,excluded=not row["mask"]&(1<<row["phase"]),
                   wide_excluded=not row["wide"]&(1<<row["phase"]),unknown=row["mask"]==63,
                   ties=row["sent"]==row["got"],no_lag=monotone,before_read=sense,
                   paired_send=timely,correct_before_read=exact and sense,
                   correct_paired_send=exact and timely,
                   correct_paired_arrival=exact and sense and delta<base["receipt"]-paired)


def outcome(row):
    return row["body"],row["used"],row["values"]


def summarize(table):
    timing,totals,cases = (defaultdict(Counter) for _ in range(3))
    pairs = Counter()
    arrival = defaultdict(list)
    differences = defaultdict(list)
    for (v,f,c,p,s),row in table.items():
        base = table[v,f,c,0,s]
        x = effects(row,base)
        totals[p].update(x)
        cases[p,c].update(x)
        if p==1:
            other = table[v,f,c,2,s]
            require(row["action"]==other["action"] and outcome(row)==outcome(other),
                    "direct versus phase")
            pairs["policies_1_2"] += 1
            for first,last in ((1,2),(3,4),(3,12)):
                if c!=first:
                    continue
                mirror = table[v,f,last,p,s]
                require(row["phase"]!=mirror["phase"] and row["evidence"]==mirror["evidence"]
                        and outcome(base)==outcome(table[v,f,last,0,s]) and
                        outcome(row)==outcome(mirror) and row["mask"]==mirror["mask"],
                        "mirror")
                pairs[f"{first}_{last}"] += 1
        for index,label in enumerate(("dispatch","start")):
            delay = row["receipt"]-row["origin"][index]
            paired = base["receipt"]-base["origin"][index]
            arrival[p,label].append(delay)
            differences[p,label].append(delay-paired)
            if p in MONITORED:
                stats = clocks(row,base,index)
                timing[p,label,"all"].update(stats)
                timing[p,label,row["phase"]].update(stats)
    require(pairs=={"policies_1_2":960,"1_2":80,"3_4":80,"3_12":80},"pairs")
    print("comparisons",dict(pairs))
    for p in POLICIES:
        require(totals[p]["n"]==960 and totals[p]["targets"]==400,"denominators")
        print("policy",p,dict(totals[p]))
        for c in CASES:
            x = cases[p,c]
            require(x["n"]==80,"case totals")
            print("case",p,c,"received saved exposed lost affected",
                  x["received"],x["saved"],x["exposures"],x["routine_lost"],x["routine_damaged"])
        for label in ("dispatch","start"):
            elapsed = sorted(arrival[p,label])
            delta = differences[p,label]
            print("delivery ns",p,label,"median p95 median_delta later",
                  median(elapsed),elapsed[(95*len(elapsed)-1)//100],median(delta),sum(x>0 for x in delta))
            if p in MONITORED:
                for q,count in (("all",960),(0,560),(3,200),(5,200)):
                    x = timing[p,label,q]
                    require(x["n"]==count,"phase counts")
                    print("clocks",p,label,q,dict(x))


if __name__=="__main__":
    summarize(check_tables(read("design",2400,7),indexed(read("records",4800,18)),
                           indexed(read("outcomes",4800,10))))
