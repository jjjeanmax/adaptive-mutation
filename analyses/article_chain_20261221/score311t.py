"""Evaluate strictly after the 311T clocks have been sealed. No live execution."""
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
import sys

import live311t as trial
import score297 as ref
from score277c import a, t, HERE, check, reference, groups, evaluate, prior, read, summarize

DEST = HERE/'score311t.json'


def histories():
    old = trial.prior.old
    runs = [read(f,k)['runs'] for f,k in ((old.earlier.old,prior.LOCK),(old.earlier,ref.paired.LOCK))]
    runs.extend(read(old,ref.prev.LOCK)['runs'].values())
    runs.extend(read(trial.prior,ref.LOCK)['runs'].values())
    return runs


def view(root,seal,ordered):
    check(a.c.digest(trial.DEST)==seal)
    doc,cases = trial.decode(trial.DEST.read_bytes())
    check(doc['pins']==trial.pins() and doc['clock_unit_ns']==100)
    check(doc['corporate'] is doc['original_delivery'] is None)
    history, limits = histories(), prior.limits()
    names = trial.PATHS
    rows = [[],[]]
    differences = defaultdict(Counter)
    timing = defaultdict(list)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        if i not in trial.FULL:
            continue
        refs = reference(rec)
        first = groups(refs)[1]
        if ordered:
            labels = ref.protocol.phases(refs,ref.protocol.order.ordering(rec),'ordered')
            refs = [(*r[:3],phase,*r[4:]) for r,phase in zip(refs,labels,strict=True)]
        common = limits[i][:]
        stream = {}
        for m in trial.MODES:
            key = f'{i}/{m}'
            arms = [list(trial.unpack(trial.packed(len(table),trial.LOG,table))) for table in cases.pop(key)]
            old = [trial.unpack(s.pop(key)) for s in history]
            cut = []
            for x,y,v,w,b,d,p,q,h in zip(*arms,*old,limits[i],strict=True):
                check(x[:4]==y[:4] and b[:4]==d[:4] and p[:4]==q[:4])
                check(x[-3]==y[-3]==v[-3]==w[-3]==b[-3]==d[-3]==p[-3]==q[-3])
                cut.append(min(h,*x[:4],*v[:4],*w[:4],*b[:4],*p[:4]))
            common = list(map(min,common,cut))
            stream[m] = arms,cut
        for m,(arms,cut) in stream.items():
            for z,arm in enumerate(arms):
                calcs = [evaluate(x,1<<r[3],lim,cap)
                         for x,r,lim,cap in zip(arm,refs,cut,common,strict=True)]
                rows[z].append((i,m,refs,first,arm,calcs))
            for j,(x,y) in enumerate(zip(*arms,strict=True)):
                for z,term in ((4,'block'),(5,'issued'),(6,'received'),(8,'registered'),(9,'ready')):
                    timing['old/'+term].append(x[z])
                    timing['new/'+term].append(y[z])
                    timing['difference/'+term].append(y[z]-x[z])
                for stage in ('strict','common'):
                    before,after = (v[-1][-1][j][stage] for v in rows)
                    order = ('old_first','new_first')[(i+trial.MODES.index(m)+j+1)%2]
                    for key in ('all','q'+str(refs[j][3]),'first' if j in first else 'later',order):
                        differences[stage+'/'+key].update(n=1,old=before,new=after,
                                                          gain=int(after>before),loss=int(after<before))
    check(not cases and not any(history))
    output = {k:summarize(seal,group) for k,group in zip(names,rows,strict=True)}
    clocks = {}
    for k,data in timing.items():
        check(len(data)==113239)
        clocks[k] = dict(median=median(data),p95=sorted(data)[(95*len(data)-1)//100])
    return output | dict(scorer=a.c.digest(Path(__file__)),paired=differences,
                         clocks_ns=clocks,corporate=None,original_delivery=None)


def score(root,seal):
    ref.protocol.order.provenance(root)
    results = dict(time=view(root,seal,False),order=view(root,seal,True))
    for section in results.values():
        for stage in ('strict','common'):
            first = section['paired'][stage+'/first']
            check(first['n']==2352 and first['old']+first['gain']==first['new']+first['loss'])
    results['accepted'] = all(section['new']['summary']['all'][stage+'_sets']==49 and
                              section['paired'][stage+'/first']['new']>=section['paired'][stage+'/first']['old']
                              for section in results.values() for stage in ('strict','common'))
    return results


if __name__ == '__main__':
    check(len(sys.argv)==3 or (len(sys.argv)==4 and sys.argv[3]=='--write'))
    print(t.verify_or_write(DEST,score(Path(sys.argv[1]),sys.argv[2]),len(sys.argv)==4))
