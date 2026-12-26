"""Paired projections on the frozen observations and base masks from 199."""
from pathlib import Path
import sys
import predict199 as p
from score199 import SEAL, TRAINED
from predict199 import PARTS, HERE, archives, digest, check, c, save
from phase_request_service_agreement import Options, Observer, robust


def pins():
    paths = (Path(__file__),HERE/'PLAN199B.md',p.p.LAB/'phase_request_service_agreement.py')
    check(digest(HERE/'sealed199.json')==SEAL and digest(HERE/'model199.json')==TRAINED)
    return dict(parent=p.pins(),model=TRAINED,prior=SEAL,**{x.name:digest(x) for x in paths})


def restore():
    doc = c.read('model199')
    table = {}
    for (name,method,prior,tail),values in doc['rows']:
        table[name,method,tuple(prior),tuple(tuple(x) for x in tail)] = tuple(values)
    check(len(table)==len(doc['rows']))
    return table


def replay(table,raw,lost,previous,reference):
    old = {j:v for j,*v in reference}
    owner = Observer(table)
    out = []
    for at,batch in c.r.batches(raw):
        fields = tuple(p.p.Hint(x.query.request,x.query.before,x.query.method,x.service)
                       if lost[j] else x for j,x,_ in batch)
        inputs = tuple((previous[j][0],*previous[j]) for j,_,_ in batch)
        proposals = owner.issue(at,fields,inputs,complete=True)
        for (j,_,_),field,est in zip(batch,fields,proposals,strict=True):
            check(est.previous==previous[j][0])
            if j in old and old[j][2]!=63:
                out.append((j,est.conditional))
            else:
                check(est.conditional==est.previous)
        statuses = {x.query.request:raw[j][2][1] for j,x,_ in batch}
        check(owner.close(tuple(z for _,_,z in batch),statuses,verified=True))
    proposed = dict(out)
    result = []
    for j,ctx in enumerate(p.contexts(raw,lost)):
        if j in proposed:
            check(list(p.select(table,ctx))==old[j][:4])
            v = robust(table,ctx)
            check(v.stable==proposed[j] and all(x in (63,old[j][2]) for x in v))
            if min(v)!=63:
                result.append((j,*v))
    return result


def freeze(folder,root):
    profile = pins()
    doc = c.read('sealed199')
    check(doc['pins']==p.pins())
    table = restore()
    baseline = p.baseline()
    answers = {}
    for part in PARTS:
        for i,rec in enumerate(archives.series(folder,root,part)):
            raw = archives.m.incoming(rec) if part=='r08b' else archives.historical_inputs(rec)
            for mode in ('single','bursts'):
                path = f'{part}/{mode}/{i}'
                lost = tuple(archives.m.losses(len(raw),mode,i))
                answers[path] = replay(table,raw,lost,baseline.pop(path),doc['records'].pop(path))
        print(part,i+1,flush=True)
    check(not doc['records'] and not baseline and len(answers)==528 and pins()==profile)
    return dict(pins=profile,names=Options._fields,records=answers)


if __name__ == '__main__':
    save('sealed199b',freeze(*map(Path,sys.argv[1:3])),sys.argv[3:])
