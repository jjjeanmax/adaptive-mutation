"""Descriptive joint bounds only. Reference labels never enter history construction."""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
import sys
import score201
from score202c import archives, b, c, check, HERE, digest, save
from phase_request_history import LIMIT, Query
from phase_request_series import Intake, Link
from phase_request_once import Work


def encode(names, rows):
    # As in contrast168.extend, retain every mapping tied for least code.
    hosts, objects = map(dict, names)
    code = tuple((method, hosts.setdefault(host,len(hosts)),
                  objects.setdefault((host,obj),len(objects)), rotated, status)
                 for method,host,obj,rotated,status in rows)
    return code, (frozenset(hosts.items()),frozenset(objects.items()))


EMPTY = (), frozenset([(frozenset(),frozenset())]), None


def extend(history,t,steps):
    groups, names, last = history
    choices = []
    for step in steps:
        check(1<=len(step)<=2 and sum(x[3] for x in step)<=1)
        if any(x[3] for x in step):
            choices.append((tuple(sorted(step,key=lambda x:x[3])),))
        else:
            choices.append({step,step[::-1]})
    ways = [encode(m,sum(order,())) for order in product(*choices) for m in names]
    least = min(x for x,_ in ways)
    return groups+(least,),frozenset(m for x,m in ways if x==least),t


def lookup(paths,k,t):
    groups,names,last = paths.get(k,EMPTY)
    if last is None or t-last>LIMIT:
        return EMPTY
    check(last<t)
    return groups,names,last


def views(history, item):
    groups,names,_ = history
    q = item.query
    now = (q.method,item.service,q.resource,False,None)
    key = min(encode(m,(now,))[0] for m in names)
    full = groups,key
    short = full
    if (q.method=='GET' and len(groups)<=6 and
            all(len(x)==1 and x[0][0]=='GET' for x in groups)):
        short = 'GET',tuple((x[0][1],x[0][4]) for x in groups),key[0][1]
    return full,short


def observations(batches,codes):
    paths, closed, seen = {},set(),set()
    last = -1
    for t,batch in batches:
        check(t>last and batch)
        last = t
        for j,item,_ in batch:
            q = item.query
            check(q.request not in seen and q.before not in closed)
            seen.add(q.request)
            yield j,views(lookup(paths,q.before,t),item)
        by_key, targets = defaultdict(list),set()
        for j,item,link in batch:
            q = item.query
            check(link.request==q.request)
            if link.after!=q.before:
                check(link.after not in targets|closed and link.after not in paths)
                targets.add(link.after)
            row = q.method,item.service,q.resource,link.after!=q.before,codes[j]
            by_key[q.before].append((row,link.after))
        done = set()
        for k in by_key.keys()-targets:
            h, steps = lookup(paths,k,t),[]
            paths.pop(k,None)
            while k in by_key:
                check(k not in done)
                done.add(k)
                batch = by_key[k]
                steps.append(tuple(row for row,_ in batch))
                target = next((name for row,name in batch if row[3]),k)
                if target==k:
                    break
                closed.add(k)
                k = target
            paths[k] = extend(h,t,steps)
        check(done==by_key.keys())


def controls(extra):
    if extra:
        # Constructed sensitivity check only. No timing or delivery claim.
        jobs = [[(j+1,h,j,'key') for j,h in enumerate((0,1,1,1))]]*128
    else:
        check(digest(HERE/'live201.json')==score201.SEAL)
        jobs = []
        for sequence in c.read('live201')['records']:
            job = []
            for key,_,_,run in sequence:
                w = Work(*key)
                job.append((run[0][0],w.service,w.resource,str(w.version)))
            jobs.append(job)
    check(len(jobs)==128)
    for job in jobs:
        check(len(job)==4)
        batches = []
        for j,(at,h,obj,version) in enumerate(job):
            item = Intake(Query(str(j),version,obj,'GET'),h)
            batches.append((at,((j,item,Link(str(j),version)),)))
        for _,obs in observations(batches,[200]*4):
            yield obs


def archive(root):
    for rec in archives.m.source(root):
        raw = archives.m.incoming(rec)
        physical = dict(observations(c.r.batches(raw),[row[2][1] for row in raw]))
        refs = b.reference(rec)
        first = b.firsts(rec,refs)
        check(len(refs)==len(raw)==len(physical))
        for j,row in enumerate(refs):
            if row[3] in (0,1):
                yield physical[j], row[3], int(row[3]==1 and j in first)


def cells(rows,view):
    groups = defaultdict(Counter)
    for obs,q,first in rows:
        cell = groups[obs[view]]
        cell[q] += 1
        cell[4] += first
    return [tuple(x[j] for j in range(5)) for x in groups.values()]

def assess(groups):
    # Every pure cell can always get all its answers right. Only mixed cells
    # require choices. A larger state set is weakly dominated by {q0,q1}.
    mixed = sorted(x for x in groups if x[1] and x[0]+x[2]+x[3])
    totals = [sum(x) for x in zip(*groups,strict=True)]
    pure = [n-sum(x[j] for x in mixed) for j,n in enumerate(totals)]
    limits = [n//20 for n in totals]
    targets = [(4*n+4)//5 for n in totals]
    counts = Counter()
    best = {}
    check(len(mixed)<=10)
    for choices in product((1,2,3),repeat=len(mixed)):
        right = pure.copy()
        excluded = [0]*5
        for row,decision in zip(mixed,choices,strict=True):
            for j,n in enumerate(row):
                bit = 2 if j in (1,4) else 1
                right[j] += n*(bit==decision)
                excluded[j] += n*(not (bit&decision))
        ok = [n>=target for n,target in zip(right,targets,strict=True)]
        safe = [x<=limit for x,limit in zip(excluded,limits,strict=True)]
        counts['enumerated'] += 1
        if not all(safe[:4]):
            continue
        cases = dict(exclusion_only=True, archive=all(ok[:2]), all_sources=all(ok[:4]))
        for name,keep in cases.items():
            if not keep:
                continue
            for suffix in ('','_first_safe'):
                if suffix and not safe[4]:
                    continue
                tag = name+suffix
                counts[tag] += 1
                metrics = dict(q0=right[0],q1=right[1],first=right[4],
                               total=right[0]+right[1],control201=right[2],abbb=right[3],
                               pooled=right[0]+right[1]+right[2]+right[3])
                record = best.setdefault(tag,{})
                for k,v in metrics.items():
                    record[k] = max(v,record.get(k,0))
    return dict(cells=len(groups),mixed=mixed,totals=totals,limits=limits,targets=targets,
                counts=counts,maxima=best,
                joint=bool(counts['all_sources']),
                joint_with_first=best.get('all_sources_first_safe',{}).get('first',-1)>=targets[4])


def run(root):
    rows = list(archive(root))
    older = [(o,2,0) for o in controls(False)]
    extra = [(o,3,0) for o in controls(True)]
    sources = dict(archive=rows,add201=rows+older,add_abbb=rows+extra,both=rows+older+extra)
    report = {}
    for j,key in enumerate(('full','short')):
        report[key] = {name:assess(cells(sample,j)) for name,sample in sources.items()}
        check(report[key]['both']['totals']==[4337,760,512,512,28])
    return dict(results=report,order=['q0','q1','routine201','synthetic_abbb','first_q1'],
                archive=archives.m.PUBLIC_SHA,control=score201.SEAL,
                pins={p.name:digest(p) for p in (Path(__file__),HERE/'PLAN204.md',
                      HERE/'score200.py',HERE/'measure138.py')},
                live_delivery=None,external_incidents=None)


if __name__ == '__main__':
    save('bounds204',run(Path(sys.argv[1])),sys.argv[2:])
