"""Passive two-field fault set and one-bit repeat sensitivity, fixed r08b groups."""
from pathlib import Path
import sys
import score176 as prior
from score176 import c, HERE, check, digest, save, singleton, ALL
from phase_request_resilient import (Observer, Hint, conditioned, recent, at_most_one)


NAMES = ('base','both','resilient','repeat','inverted','bad_method','bad_service')
MODES = ('single','bursts')


def pins():
    paths = (Path(__file__), HERE/'PLAN176B.md', HERE/'score176.py',
             c.model.LAB/'phase_request_resilient.py')
    return prior.plan.pins() | {v.name:digest(v) for v in paths}


def sensor(windows, x):
    # This is the only point that observes the object's identity before loss.
    q = x.query
    same = any(y.service == x.service and y.query.resource == q.resource
               for w in windows.get(q.before, ()) for y in w.last)
    return Hint(q.request, q.before, q.method, x.service, same)


def replay(groups, lost, reference, renamed=False):
    obs = Observer(*c.setup())
    tape = {}
    for tick,batch in groups:
        if renamed:
            tick += 1234567
            batch = c.rename(batch)
        calls = tuple(sensor(obs.windows,x) if j in lost else x for j,x,_ in batch)
        reply = obs.begin(tick,calls,complete=True)
        check(obs.valid)
        for (j,_,_),v,dec in zip(batch,calls,reply,strict=True):
            check(j not in tape)
            base,_,verb,service,both,_,_,actual = (a[j] for a in reference)
            check(base==dec.base)
            if j not in lost:
                check(set(dec)=={base})
                tape[j] = (base,)*len(NAMES)
                continue
            table = obs.ready.get(v.before)
            seen = recent(obs.windows.get(v.before,()),v.service)
            positive,negative = (conditioned(table,tick,v.method,v.service,seen,b)
                                 for b in (v.repeated,not v.repeated))
            check(positive & actual == actual and positive & both == positive)
            check(dec[1:]==(singleton(both),singleton(verb|service),singleton(positive)))
            other = 'POST' if v.method=='GET' else 'GET'
            novel = max((x for x in table if x is not None),default=-1)+1 if table else 0
            flip = at_most_one(table,tick,other,v.service)
            fresh = at_most_one(table,tick,v.method,novel)
            check(all(b & actual == actual for b in (dec.resilient, flip, fresh)))
            tape[j] = (*dec,singleton(negative),flip,fresh)
        check(obs.finish(tuple(link for _,_,link in batch)))
    check(len(tape)==len(reference[0]))
    return [tape[j] for j in range(len(tape))]


def capture(root):
    manifest = pins()
    parent = prior.forecasts()
    entries = {}
    for i,rec in enumerate(c.model.b.m.source(root)):
        groups = c.r.batches(c.model.b.m.incoming(rec))
        n,source = parent['entries']['r08b/'+str(i)]
        check(n==0)
        for mode in MODES:
            count,*trace = source[mode]
            ref = c.recover(trace,len(prior.NAMES))
            lost = {j for j,v in enumerate(c.r.losses(len(ref[0]),mode,i)) if v}
            check(len(lost)==count)
            result = replay(groups,lost,ref)
            check(result==replay(groups,lost,ref,True))
            entries[f'{i}/{mode}'] = [count,*c.model.stored(result)]
    check(len(entries)==24 and pins()==manifest)
    return dict(pins=manifest,parent=prior.PIN,names=NAMES,entries=entries)


if __name__=='__main__':
    save('sealed176b',capture(Path(sys.argv[1])),sys.argv[2:])
