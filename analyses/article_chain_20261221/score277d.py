"""Evaluate the interleaved workloads on shared controls with all prior limits."""
from collections import Counter,defaultdict
import json
from pathlib import Path
from statistics import median
import sys

import live277d as trial
import score277c as paired
from score277c import a,t,HERE,check,reference,groups,evaluate,prior,read,summarize

DEST=HERE/'score277d.json'
LOCK='e9c91e6a80fe88fa9b562289839fceeb5d139ee655d87d275250f8fb8a07766a'


def score(root):
    limits=prior.limits()
    names=trial.PATHS
    doc=read(trial,LOCK)
    sources=[doc['runs'][k] for k in names]
    history=[read(f,k)['runs'] for f,k in ((trial.earlier.old,prior.LOCK),(trial.earlier,paired.LOCK))]
    rows=[[],[]]
    differences=defaultdict(Counter)
    timing=defaultdict(list)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        if i not in trial.FULL:
            continue
        refs=reference(rec)
        first=groups(refs)[1]
        cases={}
        common=limits[i][:]
        for m in trial.MODES:
            arms=[list(trial.unpack(s.pop(f'{i}/{m}'))) for s in sources]
            old=[trial.unpack(s.pop(f'{i}/{m}')) for s in history]
            cut=[]
            for x,y,v,w,h in zip(*arms,*old,limits[i],strict=True):
                check(x[:4]==y[:4] and x[-3]==y[-3]==v[-3]==w[-3])
                cut.append(min(h,*x[:4],*v[:4],*w[:4]))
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
                    order=('old_first','new_first')[(i+trial.MODES.index(m)+j+1)%2]
                    for key in ('all','q'+str(refs[j][3]),'first' if j in first else 'later',order):
                        differences[stage+'/'+key].update(n=1,old=before,new=after,gain=int(after>before),loss=int(after<before))
    check(not any(sources+history))
    output={k:summarize(LOCK,group) for k,group in zip(names,rows)}
    clocks={}
    for k,data in timing.items():
        check(len(data)==113239)
        clocks[k]=dict(median=median(data),p95=sorted(data)[(95*len(data)-1)//100])
    return output|dict(scorer=a.c.digest(Path(__file__)),paired=differences,
                       clocks_ns=clocks,corporate=None,original_delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
