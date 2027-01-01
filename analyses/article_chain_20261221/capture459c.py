"""Cross-evaluate a two-gap estimator and the equal-input policy on old records."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture459 import (Stream, pairs, observe, MODES, truth, grid,
                       c, seal_digest, load, commit, require)
from phase_period459c import Learned, Cycles, policy, maximum, ALL

NAMES = ('base','trained','period','both')


def stream(r,times,mode):
    two = (Stream(drop=mode=='loss'),Cycles(drop=mode=='loss'))
    events = iter(observe(r))
    e = next(events,None)
    for t in times:
        while e and e[0]<t:
            for s in two:
                s.feed(*e)
            e = next(events,None)
        yield tuple(s.view(t) for s in two)


def fit():
    models = Learned(),Learned()
    for src,_,r,_ in c.inputs(True):
        ts,labels = truth(r)
        ticks = grid(r,'full')
        for t,views in zip(ticks,stream(r,ticks,'full'),strict=True):
            for m,(x,y) in zip(models,views,strict=True):
                m.observe(x,0)
                m.observe(y,labels[bisect_right(ts,t)-1])
    audit = {}
    for model,(a,b) in zip(models,(NAMES[:2],NAMES[2:]),strict=True):
        for name,table in ((a,model.full),(b,model.partial)):
            result = Counter()
            for v in table.counts.values():
                p,d = policy((maximum(v),v))
                result.update(keys=1,phase=int(p),direct=int(d),differ=int(p!=d))
            audit[name] = dict(result)
    require(audit['base']['keys']==load('seal459.json')['features'])
    return models,audit


def estimate(models,views):
    combined = []
    for model,pair in zip(models,views,strict=True):
        for left,right in zip(*(model.predict(v) for v in pair),strict=True):
            (f,d),(a,b) = policy(left),policy(right)
            combined.append((left[0],right[0],f or a,d or b,int(f!=d)+int(a!=b)))
    return combined


def capture(smoke):
    models,audit = fit()
    records,pins = [],[]
    for key,stamp,pair in pairs():
        block = {}
        for mode in MODES:
            arms = []
            for r in pair:
                ticks = grid(r,mode)
                points = sorted(set(ticks+[stamp]))
                decisions = [estimate(models,x) for x in stream(r,points,mode)]
                planned = decisions[points.index(stamp)]
                if stamp not in ticks:
                    decisions.pop(points.index(stamp))
                require(len(decisions)==len(ticks))
                arms.append((planned,decisions))
            block[mode] = arms
        pins.append(seal_digest((key,block)))
        records.append((key,zlib.compress(json.dumps(block).encode(),1)))
        if smoke and len(pins)==1:
            break
    return records,pins,dict(audit=audit,models=list(NAMES))


def score(records):
    stages = defaultdict(Counter)
    changes = defaultdict(Counter)
    for (key,t,pair),(saved,raw) in zip(pairs(),records,strict=True):
        require(key==saved)
        for mode,runs in json.loads(zlib.decompress(raw)).items():
            for r,(choice,pred) in zip(pair,runs,strict=True):
                times = grid(r,mode)
                ts,labels = truth(r)
                index = [bisect_right(ts,tick)-1 for tick in times]
                for i,name in enumerate(NAMES):
                    by = changes[mode+'/'+name]
                    by.update(scheduled=1,scheduled_diff=int(choice[i][2]!=choice[i][3]))
                    per = [stages[f'{mode}/{name}/q{q}'] for q in range(6)]
                    for stamp,j,z in zip(times,index,pred,strict=True):
                        x,y,f,d,k = z[i]
                        by.update(n=1,diff=int(f!=d),lane=k,before=int(stamp<t),
                                  before_diff=int(stamp<t and f!=d),phase=int(f),binary=int(d))
                        for m,q in ((x,0),(y,labels[j])):
                            bit = 1<<q
                            v = per[q]
                            v['n'] += 1
                            v['h'] += int(bit==m)
                            v['e'] += int(not bit&m)
                            v['unknown'] += int(m==ALL)
                        if x!=1:
                            by['routine_not_unique'] += 1
                        if not x&1:
                            by['routine_wrong'] += 1
                    for j,stamp in enumerate(ts[1:],1):
                        q = labels[j]
                        bit = 1<<q
                        m = bisect_right(times,stamp)
                        masks = []
                        delay = .125 if mode=='slow' else .25
                        while m<len(times) and index[m]==j and times[m]<stamp+delay:
                            masks.append(pred[m][i][1])
                            m += 1
                        ok = bit in masks
                        bad = any(not v&bit for v in masks)
                        per[q].update(w=1,first=int(bool(masks) and masks[0]==bit),
                                      early=int(ok),excluded=int(bad),empty=int(not masks),
                                      clean=int(ok and not bad))
    doc = dict(stages=stages,actions=changes)
    check(doc)
    return doc


def check(doc):
    stages,changes = doc['stages'],doc['actions']
    ref = load('results459.json')
    for mode in MODES:
        for name in NAMES:
            c = changes[f'{mode}/{name}']
            require(c['scheduled']==276 and 0<=c['before_diff']<=c['diff']<=c['n'])
            rows = [stages[f'{mode}/{name}/q{q}'] for q in range(6)]
            require(sum(r['n'] for r in rows)==2*c['n'] and sum(r['w'] for r in rows)==3116)
            for q,v in enumerate(rows):
                require(0<=v['clean']<=v['early']<=v['w'] and v['clean']+v['excluded']<=v['w'])
                require(v['first']<=v['early'] and v['h']+v['e']<=v['n'])
                if name=='base':
                    baseline = ref['stages'][f'{mode}/all/phase/q{q}']
                    require(all(v[k]==n for k,n in baseline.items()))
        if mode!='loss':
            for a,b in (('base','trained'),('period','both')):
                require(changes[f'{mode}/{a}']==changes[f'{mode}/{b}'])
                require(all(stages[f'{mode}/{a}/q{q}']==stages[f'{mode}/{b}/q{q}'] for q in range(6)))


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode = sys.argv[1]
    result = HERE/'results459c.json'
    if mode=='--audit':
        data = load(result.name)
        require(data['seal']==load('seal459c.json'))
        check(data)
        print('checked saved counts')
        return
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal459c.json').exists())
    records,pins,meta = capture(mode=='--smoke')
    if mode=='--smoke':
        print('shapes checked',len(records))
        return
    seal = commit(pins,meta,'seal459c.json') if mode=='--collect' else load('seal459c.json')
    require(seal['blocks']==len(records)==138 and seal['observations']==seal_digest(pins)
            and all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(records))
    if mode=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print(doc['actions']['full/both'])


if __name__=='__main__':
    main()
