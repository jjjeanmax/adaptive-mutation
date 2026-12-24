"""Supervised fragment frequency tables and two heads on separate r05 families."""
from bisect import bisect_left
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import json
import random
import sys
import numpy as np

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0,str(LAB))
from phase_replay.transition_fit import (load as original, runs, check, sha, write, build,
    split, CONTROL, AUGMENT, perturbed, slices, SOURCES, threadpool_limits)
from phase_support import SupportStream, fragments, VIEWS
from phase_gaps import GapModel, GapStream

BASE = '459f2e2e6d9ae10547d793a206dd8aed0c790b94056c2c434108630dfa586c07'
FILES = ('phase_support.py','phase_replay/support_fit.py',
         '../../analyses/article_chain_20261221/SUPPORT92.md')
MODES = CONTROL+AUGMENT


def intervals(r,f):
    tt, qq = [], []
    for t,q in sorted((a['time_s']*f,a['state']) for a in r['truth']):
        if not qq or q!=qq[-1]:
            tt.append(t)
            qq.append(q)
    return tt,qq


def label(tt,qq,t):
    j=bisect_left(tt,t)-1
    check(j>=0,'unlabelled cut')
    return qq[j],j>0 and t-tt[j]<=.2+1e-10


def table(train,words):
    # Count the last group at each observed cut, including its visible
    # prefix only. Repeated observation contributes exposure, not trials.
    state=GapStream(words)
    views={v:defaultdict(Counter) for v in VIEWS}
    diagnostic={}
    for mode in ('clean','slow_loss'):
        rng=random.Random(926)
        subsets=defaultdict(Counter)
        overlap=defaultdict(Counter)
        for i,r in enumerate(train):
            events,grid,f=perturbed(r,mode,train,rng)
            tt,qq=intervals(r,f)
            key=('dictionary',str(i))
            for t,batch in slices(events,grid[:-1]):
                x,_=state.cut(key,t,batch,SOURCES)
                q,changed=label(tt,qq,t)
                start=tt[bisect_left(tt,t)-1]
                bucket=subsets[q]
                bucket['cuts']+=1
                bucket['recent']+=int(changed)
                if x is None:
                    bucket['no_score']+=1
                    continue
                h=state.rows[key][1]
                if changed:
                    bucket['recent_with_new']+=int(any(a>=start for a,_,_ in h))
                seqs=fragments(h,state.lex)
                for view,seq in zip(VIEWS,seqs,strict=True):
                    if seq and mode=='clean':
                        views[view][seq[-1][1]][q]+=1
                overlap[tuple(word for _,word in seqs[0][-2:])][q]+=1
            state.close(key)
        stats=[]
        for a,b in [(0,None),(1,2),(4,5)]:
            pairs=[(c[a],c[b] if b is not None else sum(c.values())-c[0]) for c in overlap.values()]
            stats.append(dict(q=a,other=b,n=[sum(p[i] for p in pairs) for i in range(2)],
                mixed=[sum(p[i] for p in pairs if min(p)>0) for i in range(2)],
                unavoidable_single=sum(min(p) for p in pairs)))
        diagnostic[mode]=dict(support={str(q):dict(v) for q,v in subsets.items()},pairs=stats)
    return {v:[[list(w),[c[q] for q in range(6)]] for w,c in sorted(d.items())]
            for v,d in views.items()}, diagnostic


def weights(changed,scale):
    raw=np.where(changed,scale,1.)
    check(len(raw)>0,'empty run')
    return raw*(476*36/raw.sum())


def collect(payload):
    part,records,j,vocab=payload
    words,base,_=original(BASE)
    state=SupportStream(words,base,vocab)
    rng=random.Random((91001 if part=='train' else 91201)+j)
    mode=MODES[j]
    y,a,s0,x,w,u=[],[],[],[],[],[]
    changes=0
    for i,r in enumerate(records):
        use=mode
        if mode in ('overlay','heavy') and not any(
                s['scenario']==0 and s['family']!=r['family'] for s in records):
            use='clean' if mode=='overlay' else 'combined'
        events,grid,f=perturbed(r,use,records,rng)
        tt,qq=intervals(r,f)
        key=('fit',str(i))
        flags=[]
        for t,batch in slices(events,grid[:-1]):
            status,_,z=state.cut(key,t,batch,SOURCES)
            q,changed=label(tt,qq,t)
            y.append(q)
            a.append(z is not None)
            s0.append(r['scenario']==0)
            if z is not None:
                x.append(np.asarray(z,dtype=np.float64))
                flags.append(changed)
        state.close(key)
        changes+=sum(flags)
        w.extend(weights(flags,1.)/len(records))
        u.extend(weights(flags,4.)/len(records))
    return part,mode,tuple(map(np.asarray,(x,y,a,s0,w,u))),dict(cuts=len(y),rows=len(x),recent=changes)


def fit(root,dest):
    check(not dest.exists(),'destination exists')
    records=runs(root,'r05')
    train=[r for r in records if r['split']=='train']
    tr,va=split(records)
    check(len(train)==36,'dictionary families')
    words,_,_=original(BASE)
    vocab,diagnostic=table(train,words)
    print(diagnostic,flush=True)
    inputs=[(part,rows,j,vocab) for part,rows in [('train',tr),('tune',va)] for j in range(len(MODES))]
    samples={'train':[],'tune':[]}
    details={'train':{},'tune':{}}
    with ProcessPoolExecutor(max_workers=5) as pool:
        for part,mode,pack,stats in pool.map(collect,inputs):
            print(part,mode,stats,flush=True)
            samples[part].append(pack)
            details[part][mode]=stats
    params,summary={},{}
    for name,i in [('support',4),('weighted',5)]:
        valid=[x[:5] for x in samples['tune']]
        data=[(*x[:4],x[i]) for x in samples['train']]
        params[name],summary[name]=build(data,valid)
    dest.mkdir()
    for name,v in params.items():
        path=dest/(name+'.json')
        write(path,v)
        summary[name]['sha']=sha(path)
    write(dest/'selection.json',dict(models=summary,base=BASE,vocabulary=vocab,diagnostic=diagnostic,
          parts=details,files={f:sha(LAB/f) for f in FILES}))
    print(sha(dest/'selection.json'),flush=True)


def load(pin):
    folder=HERE/'support'
    path=folder/'selection.json'
    check(sha(path)==pin,'selection')
    info=json.loads(path.read_bytes())
    check({f:sha(LAB/f) for f in FILES}==info['files'] and info['base']==BASE,'sources')
    words,base,heads=original(BASE)
    out={'transition':heads['transition']}
    for k in ('support','weighted'):
        path=folder/(k+'.json')
        check(sha(path)==info['models'][k]['sha'],'weights')
        out[k]=GapModel(json.loads(path.read_bytes()))
    return words,base,info['vocabulary'],out


if __name__=='__main__':
    with threadpool_limits(limits=1):
        fit(Path(sys.argv[1]),Path(sys.argv[2]))
