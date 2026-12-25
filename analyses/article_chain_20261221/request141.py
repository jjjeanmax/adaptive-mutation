"""Passive comparisons. No current response or truth in the inference API."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import sys
import request139 as p
from request139 import Query, check, digest, read, save, HERE, LAB
from phase_request_structure import Predictor, BoundCall, lookup, decide, MIN_SUPPORT, ALL
from prepare135 import freeze
from outside140 import cases
from partial140 import public

PLAN = 'PLAN141.md'
TABLE = 'table141'
TRACE = 'trace141'
CUTOFF = 530000


def groups(rows):
    index = {}
    for tick,items in groupby(rows,lambda r:r[0]):
        calls = []
        for _,(request,sid,obj,method),(new,_) in items:
            q = Query(request,sid,index.setdefault(obj,len(index)),method)
            calls.append(BoundCall(q,new))
        yield tick,tuple(calls)


def vectors(rows):
    model = Predictor(((),CUTOFF))
    for tick,group in groups(rows):
        for call in group:
            vector = model.vector(tick,call.query)
            check(vector is not None)
            yield vector
        model.commit(tick,group)
        check(model.valid)


def samples(folder,split):
    check(split in ('train','validation'))
    for run in p.m.p.p.partition(folder,split):
        rows,labels,_ = p.assigned(run)
        yield from zip(vectors(rows),labels,strict=True)


def pins():
    return {f.name:digest(f) for f in (HERE/PLAN,Path(__file__),HERE/'request139.py',
            HERE/'prepare135.py',HERE/'ownership108.py',HERE/'outside140.py',
            LAB/'phase_request_structure.py',LAB/'phase_request_history.py')}


def train(folder):
    hist = [defaultdict(Counter) for _ in range(6)]
    population = Counter()
    for vec,q in samples(folder,'train'):
        for freq,k in zip(hist,vec,strict=True):
            freq[k][q] += 1
        population[q] += 1
    table = [{k:tuple(c[i] for i in range(6)) for k,c in freq.items()
              if c.total()>=MIN_SUPPORT} for freq in hist]
    cells = Counter()
    for vec,q in samples(folder,'validation'):
        cells[lookup(table,vec,0).counts,q] += 1
    for cutoff in list(range(500000,1000001,10000))+[1000001]:
        score = [[0,0,0] for _ in range(6)]
        for (c,q),n in cells.items():
            mask = decide(c,cutoff).phases
            score[q][0] += n
            score[q][1] += n*int(mask==1<<q)
            score[q][2] += n*int(not mask & 1<<q)
        if all(n and exc*20<=n for n,ok,exc in score):
            break
    check(population.total()==24434 and cells.total()==24428)
    return dict(pins=pins(),train=[population[q] for q in range(6)],validation=score,
                chosen=cutoff,table=[sorted(t.items()) for t in table])


def fitted():
    data = read(TABLE)
    check(data['pins']==pins())
    return [{freeze(k):tuple(c) for k,c in t} for t in data['table']],CUTOFF


def predictions(model,rows,chosen):
    obs = Predictor(model)
    for tick,group in groups(rows):
        for call in group:
            view = obs.view(tick,call.query)
            yield (view.mask,decide(view.counts,chosen).phases,
                   view.mask if view.level>=4 else ALL,view.level,view.counts)
        obs.commit(tick,group)
        check(obs.valid)


def series(folder,root,external):
    model,chosen = fitted(),read(TABLE)['chosen']
    out = {}
    for part in p.PARTS:
        for i,r,rows,_,missing in p.runs(folder,root,part):
            values = list(predictions(model,rows,chosen))
            if part=='r08b':
                for status in (lambda s:None,lambda s:500 if 200<=s<300 else 200):
                    alt = [(tick,q,(sid,status(s))) for tick,q,(sid,s) in rows]
                    check(values==list(predictions(model,alt,chosen)))
            out[f'{part}/{i}'] = (missing,p.sha256(p.pack(values)).hexdigest())
    for key,seq,_,_ in cases(external):
        rows = [r[:3] for r in public(seq,'clean')]
        out[key] = (0,p.sha256(p.pack(list(predictions(model,rows,chosen)))).hexdigest())
    return dict(model=digest(HERE/(TABLE+'.json')),predictions=out)


if __name__=='__main__':
    folder,root,external = map(Path,sys.argv[1:4])
    save(TABLE,train(folder),sys.argv[4:])
    save(TRACE,series(folder,root,external),sys.argv[4:])
