"""Passive two-lane replay. Test states joined only after the external seal."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture459c import (Learned, pairs, observe, MODES, truth, grid,
                       c, seal_digest, load, commit, require)
from phase_horizon461b import Fit, Monitor, features, PPM, ALL

NAMES = ('both','modal','guard')


def stream(r,ticks,mode):
    state = Monitor(drop=mode=='loss')
    events = iter(observe(r))
    e = next(events,None)
    for t in ticks:
        while e and e[0]<t:
            state.feed(*e)
            e = next(events,None)
        yield state.view(t)


def fit():
    ref,new = Learned(),Fit()
    n = k = 0
    sample = None
    for src,_,r,_ in c.inputs(True):
        require(src in ('r04','r05'))
        if sample is None:
            sample = r
        ts,labels = truth(r)
        ticks = grid(r,'full')
        previous = 0
        for t,(a,b) in zip(ticks,stream(r,ticks,'full'),strict=True):
            current = labels[bisect_right(ts,t)-1]
            for view,old,q in ((a,0,0),(b,previous,current)):
                ref.observe(view[:2],q)
                new.observe(view,old,q)
                k += 1
            previous = current
        n += 1
    require(n==72 and k==60480 and len(ref.partial.counts)==43341)
    return (ref,new.freeze()),sample,dict(training=n,positions=k,keys=len(new.table),
                                         models=list(NAMES),modes=list(MODES))


def predict(models,r,mode):
    ref,new = models
    def one(v):
        old = ref.predict(v[:2])[1][0]
        modal,guard,prob = new(features(v))
        require(0<old<=ALL and 0<modal<=ALL and modal&guard==modal
                and guard<=ALL and 0<=prob<=PPM)
        return old,modal,guard,prob
    return [[one(a),one(b)] for a,b in stream(r,grid(r,mode),mode)]


def capture(smoke):
    for path in [*(c.a.BASE/p for p in c.a.PINS), *(c.ROOT/v[0] for v in c.PINS.values())]:
        require(path.drive.upper() in ('C:','F:') and c.safe(path).is_file())
    models,sample,meta = fit()
    if smoke:
        for mode in MODES:
            pred = predict(models,sample,mode)
            require(len(pred)==len(grid(sample,mode)))
        print('training shapes checked',meta)
        return
    blocks,pins = [],[]
    for key,_,pair in pairs():
        outputs = {mode:[predict(models,r,mode) for r in pair] for mode in MODES}
        pins.append(seal_digest((key,outputs)))
        blocks.append((key,zlib.compress(json.dumps(outputs,separators=(',',':')).encode(),1)))
    require(len(pins)==138)
    return blocks,pins,meta


def score(blocks,pins):
    stages = defaultdict(Counter)
    archives = defaultdict(Counter)
    silent = defaultdict(Counter)
    reliability = defaultdict(Counter)
    moves = defaultdict(Counter)
    for (saved,raw),pin,(key,_,pair) in zip(blocks,pins,pairs(),strict=True):
        data = json.loads(zlib.decompress(raw))
        require(saved==key and pin==seal_digest((key,data)))
        for mode,runs in data.items():
            for r,pred in zip(pair,runs,strict=True):
                ts,labels = truth(r)
                times = grid(r,mode)
                index = [bisect_right(ts,t)-1 for t in times]
                cells = [[archives[f'{key[0]}/{mode}/{name}/q{q}'] for q in range(6)] for name in NAMES]
                receipts = sorted(e['time_s'] for e in r['clients']
                                  if e['actor']==c.ref.ACTORS[1])
                prev = 0
                for j,lanes in zip(index,pred,strict=True):
                    for z,q,old in zip(lanes,(0,labels[j]),(0,prev),strict=True):
                        risk = z[3]
                        target = int(q!=old)
                        bucket = sum(risk>=cut for cut in (10000,20000,50000,100000,500000))
                        a = reliability[f'{mode}/{bucket}']
                        a.update(n=1,changes=target,prob_ppm=risk,
                                 brier_ppm2=(risk-PPM*target)**2)
                        bit = 1<<q
                        for mask,rows in zip(z[:3],cells,strict=True):
                            rows[q].update(n=1,h=int(mask==bit),e=int(not mask&bit),
                                           unknown=int(mask==ALL))
                    prev = labels[j]
                for j,t in enumerate(ts[1:],1):
                    q = labels[j]
                    bit = 1<<q
                    dt = .125 if mode=='slow' else .25
                    k = bisect_right(times,t)
                    window = []
                    stop = min(t+dt,ts[j+1] if j+1<len(ts) else r['observation_end_s'])
                    after = bisect_left(receipts,t)
                    quiet = after==len(receipts) or receipts[after]>=stop
                    while k<len(times) and index[k]==j and times[k]<t+dt:
                        window.append(pred[k][1])
                        k += 1
                    passed = []
                    for i,rows in enumerate(cells):
                        masks = [z[i] for z in window]
                        bad = any(not x&bit for x in masks)
                        ok = bit in masks
                        rows[q].update(w=1,first=int(bool(masks) and masks[0]==bit),
                                       early=int(ok),empty=int(not masks),
                                       excluded=int(bad),clean=int(ok and not bad))
                        if quiet:
                            silent[f'{mode}/{NAMES[i]}/q{q}'].update(
                                w=1,first=int(bool(masks) and masks[0]==bit),
                                early=int(ok),excluded=int(bad),clean=int(ok and not bad))
                        passed.append(ok and not bad)
                    x,_,y = passed
                    moves[f'{mode}/q{q}'].update(gain=int(y and not x),loss=int(x and not y))
    for key,v in archives.items():
        stages[key.split('/',1)[1]].update(v)
    return dict(stages=stages,archives=archives,silent=silent,reliability=reliability,moves=moves)


def check(doc):
    stages = doc['stages']
    base = load('results459c.json')['stages']
    for mode in MODES:
        n = 518400 if mode=='slow' else 259200
        cal = [v for k,v in doc['reliability'].items() if k.startswith(mode+'/')]
        require(sum(v['n'] for v in cal)==n)
        require(all(0<=v['changes']<=v['n'] and 0<=v['prob_ppm']<=PPM*v['n']
                    and 0<=v['brier_ppm2']<=PPM**2*v['n'] for v in cal))
        for name in NAMES:
            rows = [stages[f'{mode}/{name}/q{q}'] for q in range(6)]
            require(sum(r['n'] for r in rows)==n and sum(r['w'] for r in rows)==3116)
            for q,v in enumerate(rows):
                group = f'{mode}/{name}/q{q}'
                splits = [doc['archives'][f'{src}/{group}'] for src in ('r04','r05','r06')]
                require(all(sum(s.get(k,0) for s in splits)==v[k] for k in v))
                require(all(0<=a<=v[k] for k,a in doc['silent'].get(group,{}).items()))
                key = f'{mode}/both/q{q}'
                old = base[key]
                if name=='both':
                    require(v==old)
                require(v['n']==old['n'] and v['w']==old['w'] and v['empty']==old['empty'])
                require(0<=v['clean']<=v['early']<=v['w'] and v['clean']+v['excluded']<=v['w'])
                require(v['first']<=v['early'] and v['h']+v['e']<=v['n'])
                if name=='guard':
                    modal = stages[f'{mode}/modal/q{q}']
                    require(all(v[k]<=modal[k] for k in ('h','e','first','early','excluded')))
                    flip = doc['moves'][f'{mode}/q{q}']
                    require(flip['gain']-flip['loss']==v['clean']-old['clean'])


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode = sys.argv[1]
    result = HERE/'results461b.json'
    if mode=='--smoke':
        capture(True)
        return
    if mode=='--audit':
        data = load(result.name)
        require(data['seal']==load('seal461b.json'))
        check(data)
        print('checked saved counts')
        return
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal461b.json').exists())
    records,pins,meta = capture(False)
    seal = commit(pins,meta,'seal461b.json') if mode=='--collect' else load('seal461b.json')
    require(seal['blocks']==len(records)==138 and seal['observations']==seal_digest(pins)
            and all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(records,pins))
    check(doc)
    if mode=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print(doc['moves'])


if __name__=='__main__':
    main()
