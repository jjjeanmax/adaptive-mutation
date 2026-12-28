"""Symmetric paired scoring. The estimator and numerical workload stay offline."""
from collections import Counter,defaultdict
from base64 import b64decode
import json
from pathlib import Path
from statistics import median
import sys
import zlib

import live277c as trial
import score276d as prior
from score276d import a,t,HERE,check,reference,groups,strata,bounds,gate,evaluate

DEST=HERE/'score277c.json'
LOCK='ced38dbbe06faae86bb49b76259a52d1a528f879022d87f4a346a068cb0a75a5'
STAGES=('correct','strict','common')


def read(file,lock):
    check(a.c.digest(file.DEST)==lock)
    doc=json.loads(zlib.decompress(b64decode(file.DEST.read_bytes().strip(),validate=True)))
    check(doc['clock_unit_ns']==100 and doc['pins']==file.pins())
    check(doc['corporate'] is doc['original_delivery'] is None)
    return doc


def summarize(lock,results):
    table=defaultdict(lambda:defaultdict(Counter))
    summary=defaultdict(Counter)
    passes=defaultdict(Counter)
    costs={}
    failures=[]
    cells={}
    for i,m,refs,first,events,values in results:
        key=f'{i}/{m}'
        group=[Counter() for q in range(6)]
        for j,(cell,v) in enumerate(zip(values,refs,strict=True)):
            group[v[3]].update(cell)
            table[m]['all'].update(cell)
            if j in first:
                table[m]['first'].update(cell)
        costs[key]=median([2*x[9]-x[2]-x[3] for x in events])/2
        check(all(group))
        cells[key]=group
        for (q,_,_),(left,right) in strata(refs,'inside').items():
            if q==3 and left and right:
                for stage in STAGES:
                    table[m]['pair_'+stage].update(bounds(*([bool(values[j][stage]) for j in side]
                                                            for side in (left,right))))
        for stage in STAGES:
            passes[m][stage]+=int(all(gate(c,stage) for c in group))
            for q,v in enumerate(group):
                if not gate(v,stage):
                    failures.append(dict(i=i,mode=m,phase=q,stage=stage,n=v['n'],
                                         actual=v[stage],need=v['n']-v['n']//5,
                                         excluded=max(v['excluded'],v['used_excluded'])))
    check(len(cells)==196)
    for m,counts in passes.items():
        check(table[m]['all']['n']==2311)
        for stage,n in counts.items():
            for kind in ('all',m.partition('/')[0]):
                summary[kind].update({stage+'_runs':n,stage+'_sets':int(n==4)})
    return dict(seal=lock,modes=table,passes=passes,summary=summary,cells=cells,
                errors=failures,median_cost_ns=costs)


def score(root):
    limits=prior.limits()
    names=('old','new')
    locks=(prior.LOCK,LOCK)
    sources=[read(f,k) for f,k in zip((trial.old,trial),locks)]
    check(all(sources[0][f]==sources[1][f] for f in ('clock','binary','python')))
    rows=[[],[]]
    differences=defaultdict(Counter)
    timing=defaultdict(list)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        if i not in trial.old.FULL:
            continue
        refs=reference(rec)
        first=groups(refs)[1]
        cases={}
        common=limits[i][:]
        for m in trial.old.MODES:
            arms=[list(trial.old.unpack(s['runs'].pop(f'{i}/{m}'))) for s in sources]
            cut=[min(h,*x[:4],*y[:4]) for x,y,h in zip(*arms,limits[i],strict=True)]
            common=list(map(min,common,cut))
            cases[m]=(arms,cut)
        for m,(arms,cut) in cases.items():
            for z,k in enumerate(names):
                calcs=[evaluate(x,1<<ref[3],lim,cap)
                       for x,ref,lim,cap in zip(arms[z],refs,cut,common,strict=True)]
                rows[z].append((i,m,refs,first,arms[z],calcs))
            for j,(x,y) in enumerate(zip(*arms,strict=True)):
                check(x[-3]==y[-3])
                for z,term in ((4,'block'),(5,'issued'),(6,'received'),(8,'registered'),(9,'ready')):
                    timing['old/'+term].append(x[z])
                    timing['new/'+term].append(y[z])
                    timing['difference/'+term].append(y[z]-x[z])
                for stage in ('strict','common'):
                    before,after=(v[-1][-1][j][stage] for v in rows)
                    for key in ('all','q'+str(refs[j][3]),'first' if j in first else 'later'):
                        differences[stage+'/'+key].update(n=1,gain=int(after>before),loss=int(after<before))
    check(all(not s['runs'] for s in sources))
    output={k:summarize(lock,group) for k,lock,group in zip(names,locks,rows)}
    clocks={}
    for k,data in timing.items():
        check(len(data)==113239)
        clocks[k]=dict(median=median(data),p95=sorted(data)[(95*len(data)-1)//100])
    return output|dict(scorer=a.c.digest(Path(__file__)),paired=differences,
                       clocks_ns=clocks,corporate=None,original_delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
