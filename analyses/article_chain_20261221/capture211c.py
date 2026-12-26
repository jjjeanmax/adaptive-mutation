"""Passive transfer of complete routine POST histories without evaluation labels."""
from pathlib import Path
import sys
import capture211 as c
from capture211 import check, digest, HERE, t, p, v, ARCH, SCOPE, ordinary
from phase_request_routine_prefix import RoutinePrefixStream, signature, LIMIT

SEAL = 'f3992be814f6f6a234152f2005c385a7c9a51869b5fc3b88b925b3cc3f948a23'


def pins():
    paths = (Path(__file__),HERE/'PLAN211C.md',p.LAB/'phase_request_routine_prefix.py')
    return dict(parent=c.pins(),prior=SEAL,**{x.name:digest(x) for x in paths})


def develop():
    records = p.c.read('live207')['rows']
    check(digest(HERE/'live207.json')==ordinary.prior.LIVE)
    ordinary.prior.controls(records)
    out = set()
    for name,fault,log,_,_ in records:
        if fault!='visible':
            continue
        past,last = (),None
        for (svc,method,_),(at,*_) in zip(ordinary.l.base.requests(name),log,strict=True):
            if last is None or at-last>LIMIT:
                past = ()
            if past and method=='POST':
                out.add(signature(method,svc,past))
            past = (*past,(method,200,svc))
            last = at
    return out


def observer(models,book):
    return RoutinePrefixStream(SCOPE,*models,routines=book)


def output(feed,data):
    raw,groups,times,receipts = data
    rows = []
    for at,batch in groups:
        tick = at+10
        answers = feed.estimate(tick,times[batch[0][0]],batch)
        out = feed.stream.matches
        check(all(z.conditional==x[2] for z,x in zip(out,answers,strict=True)))
        rows.extend(out)
        feed.finish(tick,batch,raw,receipts)
    check(len(raw)==len(rows))
    return rows


def heldout(models,book):
    data = p.c.read('live207b')
    check(digest(HERE/'live207b.json')==ordinary.LIVE)
    ordinary.grade(data['rows'])
    for job,(calls,_) in zip(ordinary.l.design(),data['rows'],strict=True):
        raw = [(row[2],(str(i),'line',(svc,path),m),('line',200))
               for i,((svc,m,path),row) in enumerate(zip(ordinary.l.inputs(job[3]),calls,strict=True))]
        f = p.Feed(models,(False,)*len(raw),'pair')
        f.stream = observer(models,book)
        result = output(f,c.single_source(raw))
        check(all(z.baseline==r[5][0] for z,r in zip(result,calls,strict=True)))
        yield result[-24:]


def freeze(root):
    stamp = pins()
    check(digest(HERE/'sealed211.json')==SEAL)
    locked = p.c.read('sealed211')['jobs']
    models,book = p.build(),develop()
    controls = list(heldout(models,book))
    jobs = {}
    for i,rec in enumerate(ARCH.m.source(root)):
        data = p.source(rec)
        for mode in v.MODES:
            lost = tuple(ARCH.m.losses(len(data[0]),mode,i))
            for case in c.prior.CASES:
                feed = p.Feed(models,lost,case)
                feed.stream = observer(models,book)
                rows = output(feed,data)
                key = f'r08b/{mode}/{i}/{case}'
                cols = c.prior.columns(rows)
                check(cols[0]==locked[key][0])
                jobs[key] = cols
        print(i+1,flush=True)
    check(len(jobs)==144 and pins()==stamp)
    return dict(pins=stamp,book=sorted(book),jobs=jobs,heldout=t.coded(controls))


if __name__=='__main__':
    t.save('sealed211c',freeze(Path(sys.argv[1])),sys.argv[2:])
