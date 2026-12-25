"""Preserve a separate frozen alignment model and checksums for three archives."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import sys
import capture158 as base
from capture158 import (HERE,LAB,read,save,check,digest,freeze,m,MIN_SUPPORT,PROFILE,
                        threshold,develop,partition,inputs,source,MODES,seal,decide)
from phase_response_alignment import Aligned,AlignedModel,VIEWS


def pins():
    return dict(base.pins(), **{f.name:digest(f) for f in (HERE/'PLAN158B.md',Path(__file__),
                             LAB/'phase_response_alignment.py')})


def features(rows):
    observer = Aligned()
    for tick,batch in groupby(rows,lambda z:z[0]):
        calls=tuple(batch)
        x=observer.begin(tick,tuple(r[1] for r in calls),complete=True)
        check(x is not None)
        yield from x
        check(observer.finish(tuple(r[2] for r in calls)))


def load():
    spec=read('model158b')
    check(spec['pins']==pins())
    return AlignedModel([{freeze(k):tuple(counts) for k,counts in cells} for cells in spec['tables']],
                        spec['cutoffs'])


def fit(folder):
    hist=[defaultdict(Counter) for _ in VIEWS]
    groups=[defaultdict(set) for _ in VIEWS]
    for r in partition(folder,'train'):
        rows,labels=develop(r)
        for vec,q in zip(features(rows), labels, strict=True):
            for i,view in enumerate(vec):
                for key in view:
                    hist[i][key][q]+=1
                    groups[i][key].add(r['family'])
    tables=[{k:tuple(c[i] for i in range(6)) for k,c in h.items()
             if c.total()>=MIN_SUPPORT and len(g[k])>=2} for h,g in zip(hist,groups)]
    raw=AlignedModel(tables,[500000]*3)
    validation=[Counter() for _ in VIEWS]
    for r in partition(folder,'validation'):
        rows,labels=develop(r)
        for vec,q in zip(features(rows),labels,strict=True):
            for counts,output in zip(validation,raw.query(vec,profile=PROFILE,complete=True),strict=True):
                counts[output.counts,q]+=1
    check(all(v.total()==24428 for v in validation))
    cuts,score=zip(*(threshold(c) for c in validation))
    return dict(pins=pins(),cutoffs=cuts,validation=score,tables=[sorted(t.items()) for t in tables])


def answers(rows,mode,i,model):
    for vec in features(inputs(rows,mode,i)):
        responses=model.query(vec,profile=PROFILE,complete=True)
        yield vec,tuple((r.phases,decide(r.counts,500000).phases,r.counts) for r in responses)


def conditional(r):
    # These are reconstructed links, never verified online.
    rows,labels=develop(r)
    unbound=sum(e['target']!='peer' for _,_,e in base.events(r))-len(rows)
    check(unbound>=0)
    return rows,labels,unbound


def capture(folder,root):
    model=load()
    result={}
    for i,r in enumerate(m.source(root)):
        rows=list(source(r))
        for mode in MODES:
            result[f'{mode}/{i}']=seal(answers(rows,mode,i,model))
        check(result[f'scaled/{i}']==result[f'clean/{i}'])
    check(i==11 and sum(result[f'clean/{i}'][0] for i in range(12))==6088)
    for part in ('test','r06'):
        for i,r in enumerate(partition(folder,part)):
            rows,_,missing=conditional(r)
            result[f'{part}/{i}']=[missing,seal(answers(rows,'clean',i,model))]
    return dict(model=digest(HERE/'model158b.json'),archive=m.PUBLIC_SHA,entries=result)


if __name__=='__main__':
    folder,root=map(Path,sys.argv[1:3])
    save('model158b',fit(folder),sys.argv[3:])
    save('sealed158b',capture(folder,root),sys.argv[3:])
