"""Recheck the fixed 476 estimates, then test on separate archive partitions."""
from bisect import bisect_right
from collections import Counter, defaultdict
from itertools import islice
import json
from pathlib import Path
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture476 as pilot
from capture476 import (c, project, seal_digest, commit, require, load, truth, target,
                        models, predict, MODES, RULES)
from capture447e import validation
from capture475 import refine
from r08_425b import operation, read_archive, reference, ARMS, LANES

PART = ('recover','carry','output','union','direct','short')


def fixed(smoke):
    # Reuse the frozen predictions only if the entire vector of commitments
    # agrees, including every answer to both clients and all eight methods.
    base = load('results476.json')
    require(base['seal']==load('seal476.json'))
    rows,pins,meta,cases = pilot.capture(smoke)
    if not smoke:
        require(seal_digest(pins)==base['seal']['observations'])
        require(all(base['seal'][k]==v for k,v in meta.items()))
    totals = defaultdict(Counter)
    for (key,blob),pin,(src,_,r,_) in zip(rows,pins,islice(c.inputs(smoke),len(rows)),strict=True):
        pred = json.loads(zlib.decompress(blob))
        require(key==[src,r['run_id']] and seal_digest((key,list(project(r)),pred))==pin)
        times,labels = truth(r)
        end = r['observation_end_s']
        ends = [e['ended_s'] for e in r.get('episodes',()) if not e['right_censored']]
        for i,t in enumerate(times[1:],1):
            if labels[i]!=0:
                continue
            stop=min(end,t+.25,times[i+1] if i+1<len(times) else end)
            markers=[u for u in ends if t<=u<stop]
            require(len(markers)<=1)
            for m,lanes in pred.items():
                require(not any(t<u<stop for u,_ in lanes[1]))
                adjacent=[(u,answers) for u,answers in lanes[0] if t<u<stop]
                for lag in (0,50,200,250):
                    start=markers[0]+lag/1000 if markers else stop
                    visible=[a for u,a in adjacent if start<u]
                    for j,rule in enumerate(RULES):
                        masks=[a[j] for a in visible]
                        first=masks[0] if masks else 63
                        err=any(not mask&1 for mask in masks)
                        totals[f'{src}/{m}/{rule}/{lag}'].update(
                            n=1,marked=len(markers),visible=int(start<stop),
                            next=int(bool(masks)),h=int(first==1),e=int(not first&1),
                            hit=int(1 in masks),error=int(err),clean=int(1 in masks and not err))
    if not smoke:
        require(totals.keys()==base['other'].keys())
        for k,r in base['other'].items():
            require(all(totals[k][v]==n for v,n in r.items()))
    return totals


def passive(row):
    return [(x[3],refine(operation(x[1]),x[1].split(' ')[-1]),x[6]) for x in row['q']]


def apply08(line,tables,mode):
    states = {k:[0]*len(tables) for k in LANES}
    counter=Counter()
    log=[]
    for lane,op,code in line:
        masks=[]
        counter[lane]+=1
        for j,tbl in enumerate(tables):
            mask,links=tbl.rows[states[lane][j]][op]
            masks.append(mask)
            k=None if mode=='none' or mode=='hidden' and counter[lane]%5==0 else code
            states[lane][j]=links.get(k,0)
        log.append(masks)
    return log


def inputs(smoke):
    if smoke:
        for src,_,r,_ in islice(c.inputs(True),3):
            yield src,r
    else:
        for src,_,r,_ in validation():
            yield src,r
        for r in read_archive():
            yield 'r08b',r


def capture(smoke):
    all_tables=models()
    tables=[all_tables[RULES.index(k)] for k in PART]
    rows,pins=[],[]
    for src,r in inputs(smoke):
        if src=='r08b':
            events=passive(r)
            pred={m:apply08(events,tables,m) for m in MODES}
        else:
            events=list(project(r))
            pred={m:predict(events,tables,m) for m in MODES}
        pins.append(seal_digest((src,events,pred)))
        rows.append(zlib.compress(json.dumps(pred,separators=(',',':')).encode(),1))
    require(len(rows)==(3 if smoke else 60))
    return rows,pins


def score(rows,pins,smoke):
    stats,changes,windows = (defaultdict(Counter) for _ in range(3))

    def add(src,m,q,masks,switched=False):
        for j,mask in enumerate(masks):
            bit=1<<q
            old=masks[0]
            key=f'{src}/{m}/{PART[j]}/q{q}'
            stats[key].update(n=1,h=int(mask==bit),e=int(not mask&bit),
                              diff=int(mask!=old),gain=int(mask==bit and old!=bit),
                              lost=int(mask!=bit and old==bit),
                              harm=int(not mask&bit and old&bit!=0),
                              fixed=int(mask&bit!=0 and not old&bit))
            if switched:
                changes[key].update(n=1,h=int(mask==bit),e=int(not mask&bit))
    for blob,pin,(src,r) in zip(rows,pins,inputs(smoke),strict=True):
        pred=json.loads(zlib.decompress(blob))
        raw=passive(r) if src=='r08b' else list(project(r))
        require(pin==seal_digest((src,raw,pred)))
        if src=='r08b':
            for m,forecasts in pred.items():
                prev={}
                for x,masks,facts in zip(r['q'],forecasts,reference(r),strict=True):
                    for name,pos in ARMS.items():
                        key=facts[0],name
                        q=x[pos]
                        add(src+'_'+name,m,q,masks,key in prev and prev[key]!=q)
                        prev[key]=q
            continue
        times,labels=truth(r)
        end=r['observation_end_s']
        for m,lanes in pred.items():
            for i,lane in enumerate(lanes):
                for t,masks in lane:
                    if t<end:
                        add(src,m,target(times,labels,i,t),masks)
            clock=[u for u,_ in lanes[1]]
            for i,t in enumerate(times[1:],1):
                stop=min(end,t+.25,times[i+1] if i+1<len(times) else end)
                a=bisect_right(clock,t)
                w=[]
                while a<len(clock) and clock[a]<stop:
                    w.append(lanes[1][a][1])
                    a+=1
                q=labels[i]
                bit=1<<q
                for j,rule in enumerate(PART):
                    masks=[z[j] for z in w]
                    err=any(not mask&bit for mask in masks)
                    windows[f'{src}/{m}/{rule}/q{q}'].update(
                        n=1,clean=int(bit in masks and not err),empty=int(not w),e=int(err))
    return dict(returns=stats,changes=changes,windows=windows)


def audit(doc,smoke=False):
    for k,row in doc['returns'].items():
        src,m,rule,q=k.split('/')
        old=doc['returns'][f'{src}/{m}/recover/{q}']
        require(row['n']==old['n'] and row['h']+row['e']<=row['n'])
        require(row['h']-old['h']==row['gain']-row['lost'])
        require(row['e']-old['e']==row['harm']-row['fixed'])
    for row in doc['other'].values():
        require(0<=row['clean']<=row['hit']<=row['next'] and row['h']<=row['hit'])
        require(row['e']<=row['error']<=row['next'] and row['clean']+row['error']<=row['next'])
    if not smoke:
        require(doc['seal']['blocks']==60)
        for ref,n in [('r08b_order',107),('r08b_time',99)]:
            for name,count in [('returns',6088),('changes',n)]:
                require(sum(r['n'] for k,r in doc[name].items() if k.startswith(ref+'/'))==count*18)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results476c.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal476c.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal476c.json').exists())
    rows,pins = capture(smoke)
    seal={}
    if not smoke:
        meta=dict(rules=list(PART))
        seal=commit(pins,meta,'seal476c.json') if create else load('seal476c.json')
        require(seal['blocks']==len(pins)==60 and seal['observations']==seal_digest(pins))
        require(seal['rules']==list(PART))
    doc=dict(seal=seal,**score(rows,pins,smoke),other=fixed(smoke))
    audit(doc,smoke)
    if smoke:
        print('Technical check passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print('476 original hash, neighbour windows and 60 separate sessions reproduced.')


if __name__=='__main__':
    main()
