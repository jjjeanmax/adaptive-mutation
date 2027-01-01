"""Chronological passive paired replay. Keep the two cross-fit folds separate."""
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture462d import (archive, c, commit, learn, load, MODES,
                         observe, require, seal_digest, truth)
from phase_consensus463 import Interpreter, Monitor, METHODS, make_step


def examples(events,step,m):
    counts = [0,0]
    monitor = Monitor(step)
    for t,i,op,code in events:
        drop = m=='loss' and i is not None and counts[i]%5==4
        key = monitor.feed(i,op,code,drop=drop)
        if i is not None:
            counts[i] += 1
            yield t,i,key
    monitor.finish()


def target(ts,labels,i,t):
    j = bisect_right(ts,t)-1
    return labels[j] if i and j>=0 else 0


def train():
    rows = list(archive(True,True))
    require(len(rows)==144 and sum(len(r) for _,r in rows)==37936)
    sources = ['r04','r05']
    steps = {s:make_step(learn([l for k,l in rows if k[0]!=s])[-1]) for s in sources}
    models = {m:Interpreter() for m in MODES}
    used = set()
    for src,_,r,_ in c.inputs(True):
        ts,labels = truth(r)
        events = list(observe(r))
        used.add((src,r['family']))
        for m in MODES:
            for t,i,key in examples(events,steps[src],m):
                if t<r['observation_end_s']:
                    models[m].add(sources.index(src),r['family'],key,target(ts,labels,i,t))
    require(len(used)==36)
    return make_step(learn([r for k,r in rows])[-1]),models,used


def stress(step,models):
    out = {}
    for g,prefix,denied in [('clean','GOCCCHJR',()),('retry','GOOCCCHJR',(1,)),
                            ('shared','GCCOOCCCHJR',(1,2,3))]:
        events = []
        for pos,op in enumerate(prefix):
            code = 401 if pos in denied else 200
            events.extend([(pos,None,op,code),(pos+.5,0,None,code)])
        for m in MODES:
            calls = list(examples(events,step,m))
            require(len(calls)==len(prefix))
            out[g+'/'+m] = list(models[m].issue(calls[-1][-1])[0])
    return out


def capture(smoke):
    step,models,used = train()
    issue = {m:lru_cache(maxsize=16384)(models[m].issue) for m in MODES}
    cases = stress(step,models)
    records,pins = [],[]
    for src,_,r,_ in c.inputs(smoke):
        key = [src,r['run_id']]
        require(((src,r['family']) in used)==smoke)
        events = list(observe(r))
        pred = {}
        for m in MODES:
            lanes = [[],[]]
            for t,i,s in examples(events,step,m):
                answers,base,counts = issue[m](s)
                lanes[i].append((t,answers,base,counts))
            pred[m] = lanes
        pins.append(seal_digest((key,events,pred)))
        records.append((key,zlib.compress(json.dumps(pred,separators=(',',':')).encode(),1)))
        if smoke and len(records)==3:
            break
    require(len(pins)==(3 if smoke else 276))
    return records,pins,cases


def calibration(scores,group,q,weights):
    denom=sum(weights)
    top=max(weights)
    confidence=top/denom
    # Brier in millionths with all six terms. First maximum for calibration only.
    err=round(1_000_000*sum((w/denom-(j==q))**2 for j,w in enumerate(weights)))
    bin_ = max(i for i in (0,50,80,95,100) if top*100>=i*denom)
    scores[group+'/'+str(bin_)].update(n=1,squared=err,confidence=round(1_000_000*confidence),
                                       correct=int(weights.index(top)==q))
    return err


def score(records,pins,smoke):
    from itertools import islice
    stats,windows,cal,session = [defaultdict(Counter) for _ in range(4)]
    for (key,blob),pin,(src,_,r,_) in zip(records,pins,islice(c.inputs(smoke),len(records)),strict=True):
        pred = json.loads(zlib.decompress(blob))
        require(key==[src,r['run_id']] and pin==seal_digest((key,list(observe(r)),pred)))
        ts,labels = truth(r)
        end = r['observation_end_s']
        for m,lanes in pred.items():
            n=0
            error=Counter()
            for i,lane in enumerate(lanes):
                require([v[0] for v in lane]==[e['time_s'] for e in r['clients'] if e['actor']==c.ref.ACTORS[i]])
                any_e = [False]*len(METHODS)
                for t,answers,base,counts in lane:
                    if t>=end:
                        continue
                    q=target(ts,labels,i,t)
                    bit=1<<q
                    n+=1
                    for name,votes in [('uniform',base),('empirical',counts)]:
                        error[name]+=calibration(cal,m+'/'+name,q,votes)
                    for j,(rule,mask) in enumerate(zip(METHODS,answers,strict=True)):
                        require(0<mask<=63 and mask&answers[0]==mask)
                        hit = mask==bit
                        bad = not mask&bit
                        any_e[j] |= bad
                        for s in (src,'all'):
                            stats[f'{s}/{m}/{rule}/q{q}'].update(n=1,h=int(hit),e=int(bad))
                if i==0:
                    for j,rule in enumerate(METHODS):
                        session[m+'/'+rule].update(n=1,false=int(any_e[j]))
            require(n>0)
            for name,total in error.items():
                session[m+'/'+name].update(n=1,avg=round(total/n))
            times = [v for v in lanes[1] if v[0]<end]
            clock = [v[0] for v in times]
            for i,t in enumerate(ts[1:],1):
                q=labels[i]
                bit=1<<q
                stop=min(end,t+.25,ts[i+1] if i+1<len(ts) else end)
                a=bisect_right(clock,t)
                w=[]
                while a<len(times) and clock[a]<stop:
                    w.append(times[a][1])
                    a+=1
                for j,rule in enumerate(METHODS):
                    masks=[z[j] for z in w]
                    bad=any(not mask&bit for mask in masks)
                    good=bit in masks and not bad
                    if j==0:
                        old=good
                    for s in (src,'all'):
                        windows[f'{s}/{m}/{rule}/q{q}'].update(n=1,first=int(bool(w) and masks[0]==bit),
                              hit=int(bit in masks),empty=int(not w),clean=int(good),e=int(bad),
                              gain=int(good and not old),lost=int(old and not good))
    return dict(returns=stats,windows=windows,cal=cal,sessions=session)


def audit(doc,smoke):
    ref = load('results462e.json')['all']['stages']
    for section in ('windows','returns'):
        rows=doc[section]
        for k,r in rows.items():
            s,m,rule,q=k.split('/')
            base=rows[f'{s}/{m}/union/{q}']
            if s=='all':
                require(all(count==sum(rows.get(f'{a}/{m}/{rule}/{q}',{}).get(i,0)
                                      for a in ('r04','r05','r06')) for i,count in r.items()))
            require(r['n']==base['n'] and r['e']>=base['e'])
            if section=='windows':
                require(r['clean']+r['e']+r['empty']<=r['n'] and r['first']<=r['hit'])
                require(r['clean']-base['clean']==r['gain']-r['lost'])
                if not smoke:
                    require(all(base[i]==v for i,v in ref[f'{s}/{m}/{q}'].items()))
            else:
                require(r['h']+r['e']<=r['n'] and base['h']<=r['h'])
    for m in MODES:
        size = sum(v['n'] for k,v in doc['returns'].items() if k.startswith(f'all/{m}/union/'))
        if not smoke:
            require(size==204783)
        for name in ('uniform','empirical'):
            rows = [v for k,v in doc['cal'].items() if k.startswith(f'{m}/{name}/')]
            require(sum(r['n'] for r in rows)==size)
            require(doc['sessions'][m+'/'+name]['n']==(3 if smoke else 276))
    for k,out in doc['cases'].items():
        require(len(out)==len(METHODS) and all(0<q<=63 for q in out))


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode=sys.argv[1]
    result=HERE/'results463.json'
    smoke=mode=='--smoke'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load('seal463.json'))
        audit(saved,False)
        return
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal463.json').exists())
    records,pins,cases=capture(smoke)
    if not smoke:
        meta=dict(rules=list(METHODS),stress=seal_digest(cases))
        seal=commit(pins,meta,'seal463.json') if mode=='--collect' else load('seal463.json')
        require(seal['blocks']==len(records) and seal['observations']==seal_digest(pins))
        require(seal['stress']==meta['stress'])
    doc=dict(cases=cases,**score(records,pins,smoke))
    audit(doc,smoke)
    if smoke:
        print('training checks passed')
        return
    doc['seal']=seal
    if mode=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print([doc['windows'][f'all/full/{r}/q5']['clean'] for r in METHODS])


if __name__=='__main__':
    main()
