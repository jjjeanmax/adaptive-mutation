"""Passive projection of current fields only. No outcomes in predictions."""
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from itertools import repeat
from pathlib import Path
import sys
import parity172 as prior
from capture168t import forecasts, PIN, c, check, HERE, digest, save
from phase_request_projected import Observer, Partial, project, singleton, ALL
from phase_request_schedule import Observer as Baseline

NAMES = ('base','empty','verb','service','both','swap','novel','observed')


def pins():
    paths = (Path(__file__), HERE/'PLAN176.md', HERE/'parity172.py',
             c.model.LAB/'phase_request_projected.py')
    return prior.pins() | {v.name:digest(v) for v in paths}


def projected(table,t,method,service):
    other = 'GET' if method=='POST' else 'POST'
    fresh = max((x for x in table if x is not None),default=-1)+1 if table else 0
    return (project(table,t),project(table,t,method),project(table,t,None,service),
            project(table,t,method,service),project(table,t,other,service),
            project(table,t,method,fresh))


def validate(masks,actual):
    free,verb,host,both,swap,novel = masks
    check(all(type(z) is int and 1<=z<=ALL for z in (*masks,actual)))
    for little,big in ((actual,both),(both,verb),(both,host),(verb,free),(host,free),
                       (swap,host),(novel,verb)):
        check(little & big == little)


def replay(groups,lost,*,renamed=False):
    obs = Observer(*c.setup())
    tape = []
    for t,batch in groups:
        if renamed:
            t += 1234567
            batch = c.rename(batch)
        calls = tuple(Partial(x.query.request,x.query.before,x.query.method,x.service)
                      if j in lost else x for j,x,_ in batch)
        vals = obs.begin(t,calls,complete=True)
        check(obs.valid and len(batch)==len(vals))
        rows = []
        for v,(j,x,_) in zip(vals,batch,strict=True):
            if j in lost:
                masks = projected(obs.ready.get(x.query.before),t,x.query.method,x.service)
                check((v.base,v.union,v.chosen)==(ALL,masks[3],singleton(masks[3])))
                rows.append([ALL,*masks])
            else:
                check(v.base==v.chosen==v.union)
                rows.append([v.base]*(len(NAMES)-1))
        check(obs.finish(tuple(link for _,_,link in batch)))
        tape.extend(rows[::-1] if renamed else rows)
    return tape


def verify(groups,lost,tape):
    """Reveal each real current object only to this separate one-step verifier.

    Use a direct evaluation, then commit a gap, never the revealed object.
    """
    obs = Baseline(*c.setup(),prepared=False)
    for t,batch in groups:
        calls = tuple(c.Missing(x.query.request,x.query.before) if j in lost else x
                      for j,x,_ in batch)
        answers = obs.begin(t,calls,complete=True)
        check(obs.valid)
        for (j,x,_),answer in zip(batch,answers,strict=True):
            check(answer.chosen==tape[j][0])
            actual = answer.chosen
            if j in lost:
                req = x.query.request
                # A hypothetical current call cannot cast a vote for future calls.
                obs.missing.remove(req)
                try:
                    actual = obs._estimate(x).chosen
                    validate(tape[j][1:],actual)
                finally:
                    obs.missing.add(req)
                    obs.votes[req] = ALL
            tape[j].append(actual)
        check(obs.finish(tuple(link for _,_,link in batch)))


def predict(arg):
    part,i,raw,previous = arg
    groups = c.r.batches(raw)
    entries = {}
    for mode in c.MODES:
        n,*trace = previous[mode]
        expected = c.recover(trace,3)[2]
        check(len(raw)==len(expected))
        if mode=='clean':
            check(not n)
            entries[mode]=[0,*c.model.stored([tuple(repeat(v,len(NAMES))) for v in expected])]
            continue
        lost = {j for j,v in enumerate(c.r.losses(len(raw),mode,i)) if v}
        check(n==len(lost))
        tape = replay(groups,lost)
        check(tuple(v[0] for v in tape)==expected)
        if part=='r08b':
            check(tape==replay(groups,lost,renamed=True))
        verify(groups,lost,tape)
        entries[mode]=[n,*c.model.stored(tape)]
    return entries


def capture(folder,root,outside):
    manifest,source = pins(),forecasts()
    entries,extras = {},defaultdict(list)
    with ProcessPoolExecutor(max_workers=6) as pool:
        for part in ('r08b','test','r06'):
            data = c.model.b.m.source(root) if part=='r08b' else c.model.partition(folder,part)
            jobs = []
            for i,rec in enumerate(data):
                if part=='r08b':
                    raw,missing = c.model.b.m.incoming(rec),0
                else:
                    raw,_,missing = c.model.w.p.assigned(rec)
                name = f'{part}/{i}'
                n,prev = source['entries'].pop(name)
                check(n==missing)
                jobs.append((name,n,pool.submit(predict,(part,i,raw,prev))))
            for name,n,f in jobs:
                entries[name]=[n,f.result()]
            print(part,len(jobs),flush=True)
        for part,seq in c.model.controls(outside):
            i = len(extras[part])
            prev = source['external'][part][i]
            extras[part].append(pool.submit(predict,(part,i,c.model.external(seq),prev)))
        extras = {part:[f.result() for f in jobs] for part,jobs in extras.items()}
    check(not source['entries'] and len(entries)==264 and manifest==pins())
    check({k:len(v) for k,v in extras.items()}=={k:len(v) for k,v in source['external'].items()})
    return dict(pins=manifest,parent=PIN,names=NAMES,entries=entries,external=extras)


if __name__=='__main__':
    save('sealed176',capture(*map(Path,sys.argv[1:4])),sys.argv[4:])
