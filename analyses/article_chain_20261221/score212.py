"""Audit independent totals, replay frozen observations and perturb the second mark only."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import live212 as l
from live212 import (Invocation, InvocationPrefix, Completed, digest, HERE, check,
                     LANE, t, p, u, RoutinePrefixStream, Link)

PIN = '7c56cdf31cc62761370a72b5e27976221587cf8d5961e14477249bb0caf4fd2d'
MODES = ('observed','missing','late','tie','foreign','conflict','unverified','false_start')


def records():
    check(digest(HERE/'live212.json')==PIN)
    data = p.c.read('live212')
    check(data['pins']==l.pins() and data['seed']==l.SEED)
    return t.unpack(data['rows'])


def audit(job,record):
    n,divide,rotate,_ = job
    calls,ledger,commits,stored = record
    pivot = n+16
    schedule = list(l.schedule(n))
    count = len(schedule)
    check(count==n+56==len(calls))
    results = []
    metrics = defaultdict(int)
    writes = []
    last = -1
    for j,((f,path),row) in enumerate(zip(schedule,calls,strict=True)):
        signal,(tick,emitted,used,closed,receipt),_,_,value = row
        check(last<tick<emitted<used<=closed<=receipt)
        if signal:
            check(last<signal[1]<tick)
        last = receipt
        if path=='/info':
            expected = 16
        elif path.startswith('/entry/'):
            expected = 3*int(path[7:])+1
        else:
            writes.append([j,path[1:],j+1])
            metrics[path] += j+1
            expected = metrics[path]
        check(value==expected)
        results.append(value)
    check(stored==[writes,[]])
    # Infer boundaries from the delivered results, independently of launch notices.
    offset = 0
    extents = []
    for length,total,finished in ledger:
        end = offset+length
        check(offset<end<=count and calls[end-1][1][-1]<=finished)
        check(end==count or finished<=calls[end][1][0])
        check(total==sum(i*v for i,v in enumerate(results[offset:end],1)))
        extents.append(offset)
        offset = end
    check(offset==count and extents==([0,pivot] if divide else [0]))
    check([i for i,_ in commits]==([pivot,count] if rotate else [count]))
    for end,at in commits:
        check(calls[end-1][1][-1]<=at and (end==count or at<=calls[end][1][0]))
    check([(i,m[0]) for i,(m,*_) in enumerate(calls) if m]==
          [(at,k) for k,at in enumerate(extents,1)])
    return extents


def perturb(mode,notices,tick,owner,field):
    # Artificial faults in replay. In the false-start case the source itself
    # claims a fresh invocation that did not occur. No future result is used.
    if mode=='false_start' and not notices:
        return (Invocation(owner,field,2,tick-1),),True
    if not notices:
        return (),True
    m, = notices
    foreign = m._replace(scope=(owner[0],'other',owner[2]))
    if mode=='missing':
        return (),True
    if mode in ('late','tie'):
        return (m._replace(arrived=tick+int(mode=='late')),),True
    if mode=='foreign':
        return (foreign,),True
    if mode=='conflict':
        return (m,foreign),True
    return notices,mode!='unverified'


def tally(counts,label,mask):
    check(type(mask) is int and 1<=mask<=63)
    row = counts[label]
    row['n'] += 1
    row['excluded'] += int(not mask&1)
    row['unique_q0'] += int(mask==1)
    row['uncertain'] += int(mask.bit_count()>1)
    row['q0_q4'] += int(mask==17)


def replay(i,job,record,models,book):
    owner = l.scope(i)
    extents = audit(job,record)
    divided = len(extents)>1
    parent = RoutinePrefixStream(owner,*models,routines=book)
    trials = {key:InvocationPrefix(owner,LANE,book) for key in MODES}
    prior = ()
    counts = defaultdict(Counter)
    paired = []
    calls = record[0]
    for j,((f,path),row) in enumerate(zip(l.schedule(job[0]),calls,strict=True)):
        signal,(at,emitted,_,close,receipt),raw,actual,value = row
        name = f.query.request
        notices = (Invocation(owner,f,*signal),) if signal else ()
        parent.begin(at,at,(f,),complete=True)
        ans, = parent.issue(emitted,{},trusted=True)
        base, = parent.matches
        check(parent.valid and list(base)==raw and ans.phases==base.conditional)
        paired.append((f,path,value,base))
        tail = j>=len(calls)-24
        if tail:
            tally(counts,'209',base.baseline)
            tally(counts,'211c',base.conditional)
        for key,stream in trials.items():
            batch,verified = (perturb(key,notices,at,owner,f) if j==job[0]+16
                              else (notices,True))
            out = stream.issue(f,at,ans.phases,batch,prior,verified=verified,complete=True)
            if key=='observed':
                check(list(out)==actual)
                counts['boundary']['hits' if j in extents else 'false'] += int(out.started)
                counts['boundary']['expected'] += int(j in extents)
            if tail and not (key=='false_start' and divided) and (divided or key in
                    ('observed','false_start')):
                tally(counts,key,out.phases)
        check(parent.close((Link(name,LANE),),close,{name:200},verified=True))
        event = Completed(owner,name,LANE,LANE,200,close)
        prior = event,event._replace(arrived=receipt)
        check(parent.receipt(prior[1],verified=True))
    return counts,paired


def grade():
    pairs = {}
    groups = defaultdict(lambda: defaultdict(Counter))
    models,book = p.build(),u.develop()
    n = 0
    for i,(job,record) in enumerate(zip(l.design(),records(),strict=True)):
        counts,paired = replay(i,job,record,models,book)
        key = job[0],job[3]
        check(pairs.setdefault(key,paired)==paired)
        group = ('split' if job[1] else 'same')+('_commit' if job[2] else '_single')
        for label,row in counts.items():
            groups[group][label].update(row)
        n += len(paired)
    check(len(pairs)==12 and len(groups)==4 and
          all(v['observed']['n']==288 for v in groups.values()))
    return dict(raw=PIN,pins=l.pins(),score=digest(Path(__file__)),quartets=len(pairs),
                requests=n,groups=groups,incident_accuracy=None,parallel_timing=None)


if __name__=='__main__':
    t.save('score212',grade(),sys.argv[1:])
