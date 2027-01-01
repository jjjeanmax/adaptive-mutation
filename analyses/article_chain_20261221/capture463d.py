"""Paired exploratory test on already examined control recordings."""
from bisect import bisect_right
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture463 import (archive, c, commit, learn, load, observe, require,
                        seal_digest, truth, target)
from phase_consensus463 import Monitor
from phase_resolution463d import METHODS, resolve, stepper

MODES = dict(full=0,loss=5,half=2)


def forecast(events,step,period):
    monitor=Monitor(step)
    lanes=[[],[]]
    for t,i,op,code in events:
        drop=i is not None and period and (len(lanes[i])+1)%period==0
        key=monitor.feed(i,op,code,drop=bool(drop))
        if i is not None:
            lanes[i].append((t,resolve(key)))
    monitor.finish()
    return lanes


def paired(a,b,order):
    t=0
    for i,(prefix,denied) in enumerate([a,b]):
        for j,op in enumerate(prefix):
            code=401 if j in denied else 200
            yield t,None,op,code
            yield t+1,i,None,code
            t+=2
    for op,k in zip('HJR',order,strict=True):
        yield t,None,op,200
        yield t+1,None,op,200
        yield t+2,k,None,200
        yield t+3,1-k,None,200
        t+=4


def stress(step):
    cases={}
    prefixes=[('GOC',()),('GOCCC',()),('GOOCCC',(1,)),('GCCOOCCC',(1,2,3))]
    for a,b in product(prefixes,repeat=2):
        for order in product(range(2),repeat=3):
            events=list(paired(a,b,order))
            for m,period in MODES.items():
                lanes=forecast(events,step,period)
                cases[f'{m}/{a[0]}/{b[0]}/{order}']=[lane[-1][1] for lane in lanes]
    return cases


def paired_counts(cases):
    out=defaultdict(Counter)
    for k,pair in cases.items():
        m=k.split('/')[0]
        for answers in pair:
            for rule,mask in zip(METHODS,answers,strict=True):
                out[f'{m}/{rule}'].update(n=1,h0=int(mask==1),e0=int(not mask&1),
                                        h5=int(mask==32),e5=int(not mask&32),
                                        both=int(mask==1 and mask==32))
    return out


def capture(smoke):
    rows=list(archive(True,True))
    require(len(rows)==144 and sum(len(r) for _,r in rows)==37936)
    step=stepper(learn([line for _,line in rows])[-1])
    cases=stress(step)
    records,pins=[],[]
    used={k[0] for k,line in rows}
    require(used=={'r04','r05'})
    for src,_,r,_ in c.inputs(smoke):
        key=[src,r['run_id']]
        events=list(observe(r))
        pred={m:forecast(events,step,p) for m,p in MODES.items()}
        pins.append(seal_digest((key,events,pred)))
        records.append((key,zlib.compress(json.dumps(pred,separators=(',',':')).encode(),1)))
        if smoke and len(records)==3:
            break
    require(len(pins)==(3 if smoke else 276))
    return records,pins,cases


def score(records,pins,smoke):
    from itertools import islice
    stats,windows,direction,session = [defaultdict(Counter) for _ in range(4)]
    for (key,blob),pin,(src,_,r,_) in zip(records,pins,islice(c.inputs(smoke),len(records)),strict=True):
        pred = json.loads(zlib.decompress(blob))
        require(key==[src,r['run_id']] and pin==seal_digest((key,list(observe(r)),pred)))
        ts,labels = truth(r)
        end = r['observation_end_s']
        for m,lanes in pred.items():
            n=0
            clean=[0]*len(METHODS)
            for i,lane in enumerate(lanes):
                require([v[0] for v in lane]==[e['time_s'] for e in r['clients'] if e['actor']==c.ref.ACTORS[i]])
                any_e = [False]*len(METHODS)
                for t,answers in lane:
                    if t>=end:
                        continue
                    q=target(ts,labels,i,t)
                    bit=1<<q
                    n+=1
                    for j,(rule,mask) in enumerate(zip(METHODS,answers,strict=True)):
                        require(0<mask<=63 and mask&answers[0]==mask)
                        hit = mask==bit
                        bad = not mask&bit
                        any_e[j] |= bad
                        for s in (src,'all'):
                            stats[f'{s}/{m}/{rule}/q{q}'].update(n=1,h=int(hit),e=int(bad),
                                diff=int(mask!=answers[1]))
                if i==0:
                    for j,rule in enumerate(METHODS):
                        session[m+'/'+rule].update(n=1,false=int(any_e[j]))
            require(n>0)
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
                    clean[j]+=int(good and q==5)
                    if j==0:
                        old=good
                    for s in (src,'all'):
                        windows[f'{s}/{m}/{rule}/q{q}'].update(n=1,first=int(bool(w) and masks[0]==bit),
                              hit=int(bit in masks),empty=int(not w),clean=int(good),e=int(bad),
                              gain=int(good and not old),lost=int(old and not good))
            for j,rule in enumerate(METHODS):
                for s in (src,'all'):
                    direction[f'{s}/{m}/{rule}'].update(n=1,up=int(clean[j]>clean[0]),
                        down=int(clean[j]<clean[0]),same=int(clean[j]==clean[0]))
    return dict(returns=stats,windows=windows,direction=direction,sessions=session)


def audit(doc,smoke):
    ref = load('results463.json')
    for section in ('windows','returns'):
        rows=doc[section]
        for k,r in rows.items():
            s,m,rule,q=k.split('/')
            base=rows[f'{s}/{m}/supported/{q}']
            if s=='all':
                require(all(count==sum(rows.get(f'{a}/{m}/{rule}/{q}',{}).get(i,0)
                                      for a in ('r04','r05','r06')) for i,count in r.items()))
            require(r['n']==base['n'] and r['e']>=base['e'])
            if section=='windows':
                require(r['clean']+r['e']+r['empty']<=r['n'] and r['first']<=r['hit'])
                require(r['clean']-base['clean']==r['gain']-r['lost'])
            else:
                require(r['h']+r['e']<=r['n'] and base['h']<=r['h'])
                if rule=='chain':
                    require(r['diff']==0)
            if not smoke and rule=='supported' and m!='half':
                require(all(base[i]==v for i,v in ref[section][k].items() if i not in ('gain','lost')))
    for m in MODES:
        size = sum(v['n'] for k,v in doc['returns'].items() if k.startswith(f'all/{m}/supported/'))
        if not smoke:
            require(size==204783)
        for rule in METHODS:
            z=doc['cases'][f'{m}/{rule}']
            require(z['n']==256 and z['both']==0 and z['h0']<=z['e5'] and z['h5']<=z['e0'])
            u=doc['direction'][f'all/{m}/{rule}']
            require(u['up']+u['same']+u['down']==u['n']==(3 if smoke else 276))
            require(doc['sessions'][m+'/'+rule]['n']==u['n'])


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode=sys.argv[1]
    result=HERE/'results463d.json'
    smoke=mode=='--smoke'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load('seal463d.json'))
        audit(saved,False)
        return
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal463d.json').exists())
    records,pins,cases=capture(smoke)
    if not smoke:
        meta=dict(rules=list(METHODS),stress=seal_digest(cases))
        seal=commit(pins,meta,'seal463d.json') if mode=='--collect' else load('seal463d.json')
        require(seal['blocks']==len(records) and seal['observations']==seal_digest(pins))
        require(seal['stress']==meta['stress'])
    doc=dict(cases=paired_counts(cases),**score(records,pins,smoke))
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
