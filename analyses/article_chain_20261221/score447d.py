"""Join closed local executions with archived roles only after sealing."""
from collections import Counter, defaultdict
from statistics import median
import json
import zlib

from capture447d import inputs, program, require, seal_digest, c, MODES, ARMS


def update(target, name, fields):
    target[name].update(fields)


def pair_counts(first,second):
    return {k:int((v or second[k]) if k == "e" else (v and second[k]))
            for k,v in first.items()}


def evaluate(q, values, active, ctrl):
    a,o,s,start,u,r,_ = active
    ac,_,sc,_,_,rc,_ = ctrl
    local = min(r-u,250_000_000-(u-a))
    early = min(r-o,rc-ac-(o-a),250_000_000-(o-a))
    strict = min(local,rc-ac-(u-a),rc-sc-(u-s),rc-u)
    result = {}
    for name,value in zip(ARMS,values,strict=True):
        require(0 < value <= 63)
        h = value == 1 << q
        result[name] = dict(n=1,h=int(h),e=int(not value & (1<<q)),
                            early=int(h and early>0),local=int(h and local>0),
                            strict=int(h and strict>0),reserve=int(h and strict>50000))
    return result


def score(blocks,pins,smoke):
    totals = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    timings = defaultdict(lambda:defaultdict(list))
    counts = defaultdict(Counter)
    source = inputs()
    for packed,pin in zip(blocks,pins,strict=True):
        data = json.loads(zlib.decompress(packed))
        name,key,seed,flip,executions = data
        src,uid,lines = next(source)
        require(name==src and key==uid and seal_digest(data)==pin)
        ref = {}
        for mode in MODES:
            control,active = executions[mode]
            last = [None,None]
            rank = [0,0]
            current = totals[mode]
            timing = timings[mode]
            count = counts[mode]
            for step,rows,baseline in zip(program(lines,seed,flip,mode),active,control,strict=True):
                count["steps"] += 1
                pair = len(step)==2
                if pair:
                    count["pairs"] += 1
                    first,second = (r[2] for r in rows)
                    require((second[0] <= first[2]) if mode=="joint" else (second[0] >= first[2]))
                    count["both_before_dispatch"] += int(second[0] < first[2])
                    count["second_before_end"] += int(second[0] < first[6])
                    count["second_before_first_read"] += int(second[0] < first[5])
                    count["worker_overlap"] += int(max(first[3],second[3]) < min(first[6],second[6]))
                per = []
                for i,((j,r),(kind,answers,stamps),(route,blank,t0)) in enumerate(
                        zip(step,rows,baseline,strict=True)):
                    require(route==kind==c.a.operation(r) and blank is None)
                    require(r[5] == c.ref.ACTORS[j^flip])
                    a,o,s,enter,u,read,done = stamps
                    timing["to_offer"].append(o-a)
                    timing["to_use"].append(u-a)
                    timing["use_before"].append(read-u)
                    timing["read_delta"].append(read-a-(t0[5]-t0[0]))
                    count["before"] += int(u < read)
                    count["equal"] += int(u == read)
                    q = r[6]
                    tags = ["all",name,"q"+str(q),"pair_first" if pair and not i else
                            "pair_second" if pair else "alone"]
                    if last[j] is not None and q!=last[j]:
                        tags += ["change","change_q"+str(q)]
                    if r[5] == c.ref.ACTORS[0]:
                        tags.append("routine")
                    last[j] = q
                    # A binding-only prediction must not depend on order or partner.
                    independent = tuple(answers[ARMS.index(m)] for m in ("base","bound","hidden","safe"))
                    pos = j,rank[j]
                    require(independent==ref.setdefault(pos,independent))
                    rank[j] += 1
                    stats = evaluate(q,answers,stamps,t0)
                    per.append(stats)
                    for tag in tags:
                        for m,v in stats.items():
                            update(current[tag],m,v)
                if pair:
                    tags = ["both"]
                    a,b = (r for j,r in step)
                    if a[6]!=b[6] and (a[0],a[1],a[3]) == (b[0],b[1],b[3]):
                        tags.append("matched")
                    for tag in tags:
                        for m in ARMS:
                            update(current[tag],m,pair_counts(per[0][m],per[1][m]))
            require(sum(rank)==sum(map(len,lines)))
    require(smoke or next(source,None) is None)
    def summary(col):
        return dict(n=len(col),minimum=min(col),maximum=max(col),
                    median=median(col),p95=sorted(col)[(19*len(col)-1)//20])
    return dict(counts=counts,metrics=totals,
                times_ns={k:{m:summary(col) for m,col in v.items()} for k,v in timings.items()})
