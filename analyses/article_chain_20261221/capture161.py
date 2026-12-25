"""Fit and seal a passive refinement of the fixed 160B joint table."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import sys

import capture160b as old
import score160b as prior
from capture160b import (b, w, c, check, digest, read, save, HERE, LAB, freeze, partition,
                          encoded, stored, controls, external, MIN_SUPPORT, History)
from phase_request_recurrence import Receiver, Model, lookup

NAMES = ('repeat','joint')


def pins():
    paths = (HERE / 'PLAN161.md', Path(__file__), LAB / 'phase_request_recurrence.py',
             HERE / 'model160b.json', HERE / 'score160b.json')
    return old.pins() | {f.name:digest(f) for f in paths}


def samples(folder, part):
    check(part in ('train','validation'))
    for run in partition(folder,part):
        raw,labels,_ = w.p.assigned(run)
        previous = -1
        hist,seen = {},defaultdict(set)
        for (tick,call,link),label in zip(encoded(raw),labels,strict=True):
            key = call.query.before
            obj = (call.service,call.query.resource)
            check(previous < tick and key==link.after)
            state = hist.get(key,History()).append(call)
            yield run['family'],state,obj in seen[key],label
            previous,hist[key] = tick,state
            seen[key].add(obj)


def fit(folder):
    base = old.fitted()[1].tables[0]
    cells, families = defaultdict(Counter),defaultdict(set)
    train,validation = set(),set()
    for family,h,repeat,q in samples(folder,'train'):
        train.add(family)
        for key in h.inputs()[0]:
            cells[key,repeat][q] += 1
            families[key,repeat].add(family)
    for k,v in base.items():
        check(tuple(cells[k,True][i]+cells[k,False][i] for i in range(6))==v)
    table = {k:tuple(v[i] for i in range(6)) for k,v in cells.items()
             if v.total()>=MIN_SUPPORT and len(families[k])>=2}
    check(all(k in base for k,r in table))
    counts = Counter()
    for family,state,repeat,q in samples(folder,'validation'):
        validation.add(family)
        counts[lookup(base,table,state,repeat),q] += 1
    check(counts.total()==24428 and len(train)==len(validation)==18 and not train & validation)
    cutoff,stats = b.threshold(counts)
    return dict(pins=pins(),validation=stats,cutoff=cutoff,table=sorted(table.items()))


def fitted():
    spec = read('model161')
    check(spec['pins']==pins())
    original,base = old.fitted()
    return original,Model(base,{freeze(k):tuple(c) for k,c in spec['table']},spec['cutoff'])


def replay(model,rows,*,fast=False,permute=False):
    obs = Receiver(*model,prepared=fast)
    out = []
    for t,batch in groupby(encoded(rows),lambda x:x[0]):
        g = tuple(batch)
        if permute:
            g = g[::-1]
        answer = obs.begin(t,tuple(x[1] for x in g),complete=True)
        check(obs.finish(tuple(x[2] for x in g)) and obs.valid)
        out.extend(answer[::-1] if permute else answer)
    return out


def seal(model,rows,previous,*,full):
    known = prior.first.recover(previous,len(old.NAMES))[0]
    answers = replay(model,rows)
    if full:
        check(answers==replay(model,rows,fast=True,permute=True))
    return stored(list(zip(answers,known,strict=True)))


def capture(folder, root, outside):
    model = fitted()
    check(digest(HERE/'sealed160b.json')==prior.PIN)
    frozen = read('sealed160b')
    check(frozen['model']==digest(HERE/'model160b.json') and frozen['names'][0]=='joint')
    entries, extra = {},defaultdict(list)
    for part,i,record,rows,missing in c.batches(folder,root):
        raw = b.m.incoming(record) if part=='r08b' else w.p.assigned(record)[0]
        key = f'{part}/{i}'
        n,*previous = frozen['entries'].pop(key)
        check(len(rows)==len(raw) and n==missing)
        entries[key] = [n,*seal(model,raw,previous,full=part=='r08b')]
    for part,seq in controls(outside):
        previous = frozen['external'][part][len(extra[part])]
        extra[part].append(seal(model,external(seq),previous,full=True))
    check(not frozen['entries'] and len(entries)==264 and
          {k:len(v) for k,v in extra.items()}=={k:len(v) for k,v in frozen['external'].items()})
    return dict(names=NAMES,base=prior.PIN,model=digest(HERE/'model161.json'),
                entries=entries,external=extra)


if __name__=='__main__':
    folder,root,outside = map(Path,sys.argv[1:4])
    save('model161',fit(folder),sys.argv[4:])
    save('sealed161',capture(folder,root,outside),sys.argv[4:])
