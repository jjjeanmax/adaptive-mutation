"""Preserve output digests without joining the phase reference used by the scorer."""
from collections import defaultdict
from pathlib import Path
from itertools import groupby
from hashlib import sha256
from time import perf_counter_ns
import sys
import capture158b as b
from capture158b import check, save, digest, read, HERE, LAB
from phase_response_missing import Observer, Run, ALL, PROFILE
from prepare135 import pack

SEAL='56ed8ddb095e0d448be73256f6818f1e4f67e43a814f7d59bef6ff8f70fb58bc'
MODES = ('clean','single','bursts','empty')
TAGS = ('break','set','zero','omit','reported')


def pins():
    paths = (HERE/'PLAN159.md', Path(__file__), LAB/'phase_response_missing.py')
    return {f.name:digest(f) for f in paths}


def batches(folder,root):
    for i,record in enumerate(b.m.source(root)):
        yield 'r08b',i,record,list(b.source(record)),0
    for part in ('test','r06'):
        for i,record in enumerate(b.partition(folder,part)):
            rows,_,missing = b.conditional(record)
            yield part,i,record,rows,missing


def replay(rows, model, observed, timings=None):
    """Time the grouped calls on r08b only. Never mix the local and archive clocks."""
    monitor = Observer(model)
    zero,omit = {},{}
    out = []
    lost = False
    for stamp,group in groupby(observed,lambda x:x[0]):
        g = tuple(group)
        calls = tuple(r[1] for r in g)
        done = tuple(r[2] for r in g)
        if timings is not None:
            start = perf_counter_ns()
        results = monitor.begin(stamp,calls,profile=PROFILE,complete=True)
        if timings is not None:
            timings['begin'].append(perf_counter_ns()-start)
        check(monitor.transport.valid)
        for q,ans in zip(calls,results,strict=True):
            guesses = tuple(monitor.infer(states.get(q.before,Run()),q.method).phases
                            for states in (zero,omit))
            out.append((ans.phases,*guesses,ALL if lost else ans.phases))
        if timings is not None:
            start = perf_counter_ns()
        ok = monitor.finish(done)
        if timings is not None:
            timings['finish'].append(perf_counter_ns()-start)
        check(ok)
        for c,r in zip(calls,done,strict=True):
            lost |= r.size is None
            zero[r.after] = zero.pop(c.before,Run()).append(c.method, r.size or 0)
            prev = omit.pop(c.before, Run())
            omit[r.after] = prev if r.size is None else prev.append(c.method,r.size)
    check(len(out)==len(rows))
    return out


def series(model,rows,i,part,missing,prior,times=None):
    complete = None
    for mode in MODES:
        observed = list(b.inputs(rows,mode,i))
        baseline = list(b.answers(rows,mode,i,model))
        if part=='r08b':
            check(prior[f'{mode}/{i}']==b.seal(baseline))
        elif mode=='clean':
            check(prior[f'{part}/{i}']==[missing,b.seal(baseline)])
        base = [res[0][0] for _,res in baseline]
        if mode=='clean':
            complete=base
        durations = defaultdict(list) if times is not None and part=='r08b' else None
        raw = replay(rows,model,observed,durations)
        if durations is not None:
            for name,values in durations.items():
                times[mode+'/'+name].extend(values)
        answers = [(k,*r) for k,r in zip(base,raw,strict=True)]
        for old,row in zip(complete,answers,strict=True):
            check(row[1]&old==old)
            if mode=='clean':
                check(row==(old,)*5)
        yield mode,answers


def fingerprint(rows):
    return [len(rows),sha256(pack(rows)).hexdigest()]


def inputs():
    check(digest(HERE/'sealed158b.json')==SEAL)
    spec = read('sealed158b')
    check(digest(HERE/'model158b.json')==spec['model'] and spec['archive']==b.m.PUBLIC_SHA)
    return b.load(),spec['entries']


def run(folder,root,timed):
    model,prior=inputs()
    times=defaultdict(list) if timed else None
    hashes={}
    for part,i,_,rows,missing in batches(folder,root):
        for mode,answers in series(model,rows,i,part,missing,prior,times):
            hashes[f'{part}/{i}/{mode}']=[missing,fingerprint(answers)]
    check(len(hashes)==264*4)
    if times is not None:
        summary={}
        for name,values in times.items():
            n=len(values)
            values.sort()
            summary[name]=dict(n=n,median_lower_ns=values[(n-1)//2],p95_ns=values[(n*95-1)//100],
                               maximum_ns=values[-1],over_or_at_250ms=sum(t>=250000000 for t in values))
        save('local159',summary,['--write'])
    return dict(source=SEAL,code=pins(),hashes=hashes)


if __name__=='__main__':
    save('sealed159',run(*map(Path,sys.argv[1:3]),timed='--write' in sys.argv),sys.argv[3:])
