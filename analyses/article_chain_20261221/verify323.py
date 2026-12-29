"""Passive independent audit. Run python -I -B verify323.py after sealing.
Reads the design, observations and outcomes. Never calls the live collector.
"""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack

HERE = Path(__file__).resolve().parent
LIMIT = 250_000_000
POLICIES = range(5)
CASES = range(1,11)
FIELDS = (3,5)
VERSIONS = range(1,21)
SIDES = (0,1)
GOAL = {2,3,5,7,8}
EARLY = {3,4,6,7,8}
LATE = {3,4,5,7,8}
ABSENT = {7,8}


def require(ok,where):
    if not ok:
        raise ValueError(where)


def read(name,n,columns):
    raw = (HERE / (name+"323.json")).read_bytes().replace(b"\r\n",b"\n")
    rows = json.loads(raw)
    require(len(rows)==n and all(len(row)==columns for row in rows),name+" schema")
    print(name,len(rows),sha256(raw).hexdigest())
    return rows


def indexed(rows):
    by_key = {(r[0],r[1]):r[2:] for r in rows}
    require(len(rows)==len(by_key) and set(by_key)==set(product(range(1,2001),SIDES)),
            "missing or duplicated worker")
    return by_key


def original(v,field,j):
    return 100000*v+13*j+7 if field==3 else (v+3)*(j+17)+11


def result(v,field,j):
    return original(v,field,j)*(j+2)+v


def document_sha(v):
    data = b"".join(pack("<II",original(v,3,j),original(v,5,j)) for j in range(16))
    require(len(data)==128,"document size")
    return sha256(data).hexdigest()


def gate(policy,bad):
    if bad and policy==2:
        return 0
    if bad and policy in (3,4):
        return 1
    return -1


def validate(design,records,outcomes,evidence):
    require(set(row[0] for row in design)==set(range(1,2001)),"run inventory")
    combinations = set(product(VERSIONS,FIELDS,CASES,POLICIES))
    require({tuple(row[1:5]) for row in design}==combinations,"factorial coverage")
    table = {}
    assignments = {}
    digests = {v:document_sha(v) for v in VERSIONS}
    require(len(set(digests.values()))==20,"document versions")
    for run,v,field,case,policy,*part in design:
        require(all(len(s)==8 for s in part) and sorted(part[0]+part[1])==list(range(16)),
                "partitions")
        challenge = (v,field,case)
        require(assignments.setdefault(challenge,part)==part,"different policy inputs")
        clocks = []
        for side in SIDES:
            own,other = part[side],part[1-side]
            swapped = other[:2]+own[2:]
            early = swapped if case in EARLY else own
            actual = swapped if case in LATE else own
            phase = field if case in GOAL else 0
            rec = records[run,side]
            disp,start,ready,sent,got,reg,left,right,w,m,broad,g,ver,worker = rec
            delivered,use,calc,commit,stop,used,saved = outcomes[run,side]
            digest,computed = evidence[run,side]
            require(digest==digests[v],"recipient observed a different version")
            times = (disp,start,ready,sent,got,reg,left,right,delivered,use,calc,commit,stop)
            require(all(type(x) is int and x>=0 for x in times),"nonnegative integer times")
            require(disp<=start<=ready<=stop,"start order")
            if not policy:
                require((sent,got,reg,m,broad,w,ver,worker)==(0,0,0,0,0,None,None,None),
                        "unobserved control")
            else:
                require(ready<=sent<=got<=reg<=stop,"registration order")
                if case==7:
                    require(w is None and ver is None and worker is None,"missing report")
                else:
                    require((ver,worker)==(v+int(case==8),side) and w==early,"waiting rows")
                expected = 63 if case in ABSENT else (1<<field if case in EARLY else 1)
                require(m==expected and broad==(63 if case in ABSENT else 1|(1<<field)),
                        "independent phase forecasts")
            intervene = case in EARLY-ABSENT
            require(g==gate(policy,intervene),"policy")
            require(0<left<=right<=delivered<=stop and ready<=left,"source read and delivery")
            expected_used = [] if case==9 or g==0 else [
                j for j in actual if g!=1 or j in own]
            require(len(used)==len(expected_used) and set(used)==set(expected_used),"consumption")
            require(computed==[[j,result(v,field,j)] for j in used],"derived values before storage")
            if used:
                require(delivered<=use<=calc<=stop and use>0,"operation times")
            else:
                require(not (use or calc or commit),"unused but timed")
            values = {} if case==10 else dict(computed)
            require(len(saved)==len(values) and dict(saved)==values,"independent result")
            if values:
                require(calc<=commit<=stop and commit>0,"commit")
            else:
                require(not commit,"unexpected commit")
            clocks.append((disp,left,right))
            key = (v,field,case,policy,side)
            require(key not in table,"duplicate cell")
            table[key] = dict(origin=(disp,start),receipt=delivered,use=use,read=left,
                sent=sent,got=got,reg=reg,phase=phase,mask=m,wide=broad,gate=g,
                early=None if w is None else frozenset(w),allowed=frozenset(own),
                target=frozenset(actual[:2]) if case in GOAL else frozenset(),
                used=frozenset(used),values=frozenset(values.items()),saved=frozenset(values),
                evidence=(side,tuple(own),tuple(w) if w is not None else None,ver,worker,field))
        require(clocks[0]==clocks[1],"shared dispatch and read")
    require(len(table)==4000,"cases")
    return table


def efficacy(row,baseline):
    target = row["target"]
    retained = baseline["saved"] & row["allowed"]
    lost = retained-row["saved"]
    achieved = bool(target and target<=row["saved"])
    base_success = bool(target and target<=baseline["saved"])
    return dict(n=1,received=bool(row["receipt"]),used=bool(row["used"]),
                committed=bool(row["saved"]),actions=row["gate"]!=-1,
                targets=bool(target),completed=achieved,
                prevented=base_success and not achieved,assigned_rows=len(retained),
                lost_rows=len(lost),total_loss=bool(retained) and lost==retained,
                routine_saved=not target and bool(baseline["saved"]),
                routine_lost=not target and bool(baseline["saved"]) and not row["saved"],
                targets_with_partial_loss=bool(target and target&row["saved"] and not achieved))


def timeliness(row,base,origin):
    t = row["origin"][origin]
    old = base["origin"][origin]
    lag = row["reg"]-t
    ok = 0<row["sent"]<row["got"]<=row["reg"] and 0<=lag<LIMIT
    read = ok and row["reg"]<row["read"]
    now = read and row["reg"]<row["use"]
    return dict(registered=ok,before_read=read,applied=bool(now),
                paired_use=bool(now and lag<base["use"]-old),
                paired_read=bool(now and lag<base["read"]-old))


def phase_metrics(row,base):
    target = 1<<row["phase"]
    unique = row["mask"]==target
    numbers = Counter(n=1,correct=unique,excluded=not row["mask"]&target,
                      wide_excluded=not row["wide"]&target,
                      unknown=row["mask"]==63,wrong_singleton=row["mask"] not in (63,target))
    for origin,label in enumerate(("dispatch","start")):
        for measure,ok in timeliness(row,base,origin).items():
            numbers[label+"_"+measure] += ok
            numbers[label+"_correct_"+measure] += ok and unique
    return numbers


def behavior(row):
    # Forecast and actual use are independent of the scripted goal.
    actual = bool(row["used"]-row["allowed"])
    expected = None if row["mask"]==63 else bool(row["early"]-row["allowed"])
    return Counter(n=1,outside=actual,unknown=expected is None,unused=not row["used"],
                   tp=expected is True and actual,tn=expected is False and not actual,
                   fp=expected is True and not actual,fn=expected is False and actual)


def summarize(table):
    phase,counts,paired,uses = (defaultdict(Counter) for _ in range(4))
    mirrors = Counter()
    for (v,f,c,p,s),row in table.items():
        base = table[v,f,c,0,s]
        no_action = table[v,f,c,1,s]
        outcome = lambda x:(x["used"],x["values"])
        require(outcome(base)==outcome(no_action),"monitor changed result")
        if p==3:
            rule = table[v,f,c,4,s]
            require(row["gate"]==rule["gate"] and outcome(row)==outcome(rule),
                    "direct and phase policies differ")
            paired["equivalent"]["n"] += 1
        if p==1 and c in (1,3):
            alternative = table[v,f,c+1,1,s]
            require(row["phase"]!=alternative["phase"] and
                    row["evidence"]==alternative["evidence"] and
                    outcome(row)==outcome(alternative) and row["mask"]==alternative["mask"],
                    "mirror pair")
            mirrors[(c,c+1)] += 1
        x = efficacy(row,base)
        require(x==efficacy(row,no_action),"changed baseline")
        counts[p].update(x)
        if p:
            k = row["phase"]
            phase[p,k].update(phase_metrics(row,base))
            uses[p].update(behavior(row))
    require(mirrors=={(1,2):80,(3,4):80} and paired["equivalent"]["n"]==800,"paired cases")
    print("mirrored pairs",dict(mirrors),"equal policy 3/4",paired["equivalent"]["n"])
    for p in POLICIES:
        print("policy",p,dict(counts[p]))
        if p:
            print("use",p,dict(uses[p]))
            for q in (0,3,5):
                x = phase[p,q]
                require(x["n"]==(400 if q==0 else 200),"phase counts")
                print("phase",p,q,dict(x))


if __name__=="__main__":
    summarize(validate(read("design",2000,7),indexed(read("records",4000,16)),
                       indexed(read("outcomes",4000,9)),indexed(read("evidence",4000,4))))
