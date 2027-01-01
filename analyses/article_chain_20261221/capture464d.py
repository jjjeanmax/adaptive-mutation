"""Cross-fit short fragments, then reuse the model on the known 276 sessions."""
from bisect import bisect_right
from collections import Counter,defaultdict
from itertools import islice
from pathlib import Path
from random import Random
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture464c import templates,source_rows,MODES,commit,load,require,seal_digest
from capture463 import c,observe,target,truth
from phase_forward464c import Forward
from phase_balance464d import build

MODELS=('symbol','forward','reduced','balance')
METHODS=(*MODELS,'set95')


def stream(events,models,offsets,mode):
    filters=[Forward(model) for model in models]
    pred=[[],[]]
    for lane,op,code in events:
        if mode=='drop' and lane is not None and (len(pred[lane])+offsets[lane])%5==4:
            code=None
        got=[f.feed(lane,op,code) for f in filters]
        if lane is not None:
            masks=[*(r[0] for r in got),got[-1][1]]
            weights=[[round(p*1e8) for p in r[2]] for r in got]
            pred[lane].append((masks,weights))
    for f in filters:
        f.finish()
    return pred


def samples(rows,smoke):
    for key,events,i,labels in templates(rows,smoke):
        if key[3]!='odd':
            continue
        rng=Random('464c/'+str(key[:-1]))
        offsets=(rng.randrange(5),rng.randrange(5))
        yield key,events,offsets,(i,labels)
    for src,_,r,_ in islice(c.inputs(smoke),3 if smoke else 276):
        events=list(observe(r))
        yield (src,r['run_id']),events,(0,0),r


def capture(smoke):
    rows=source_rows()
    fits={src:build([line for key,line in rows if key[0]!=src]) for src in ('r04','r05')}
    total=build([line for key,line in rows])
    pins,records=[],[]
    for key,events,offsets,_ in samples(rows,smoke):
        seq=events if len(key)==4 else [(i,op,code) for t,i,op,code in events]
        models=fits[key[0]] if len(key)==4 else total
        out={m:stream(seq,models,offsets,m) for m in MODES}
        pins.append(seal_digest((key,events,out)))
        records.append(zlib.compress(json.dumps(out,separators=(',',':')).encode(),1))
    require(len(pins)==(9 if smoke else 468))
    return records,pins,rows


def score(records,pins,rows,smoke):
    stats,windows,cal,session,stress=[defaultdict(Counter) for _ in range(5)]
    for raw,pin,(key,events,offsets,info) in zip(records,pins,samples(rows,smoke),strict=True):
        out=json.loads(zlib.decompress(raw))
        require(seal_digest((key,events,out))==pin)
        if len(key)==4:
            i,labels=info
            for m,lanes in out.items():
                for slot,line in enumerate(lanes):
                    for p,(masks,_) in enumerate(line):
                        q=labels[p] if slot==i else 0
                        lab='side' if slot!=i else 'start' if p<3 else 'q'+str(q)
                        first=p==0 or slot==i and labels[p-1]!=q
                        for name,a in zip(METHODS,masks,strict=True):
                            hit=a==1<<q
                            err=not a&(1<<q)
                            tags=[lab]
                            if lab=='q5':
                                tags.append(lab+'after'+str(key[2][3]))
                            for tag in tags:
                                stress[f'{m}/{name}/{tag}'].update(n=1,h=int(hit),e=int(err),
                                    w=int(first),first=int(hit and first),excluded=int(err and first),
                                    twin_e=int(not a&1),twin_h=int(a==1))
            continue
        src=key[0]
        r=info
        ts,labels=truth(r)
        end=r['observation_end_s']
        for m,pred in out.items():
            lanes=[[],[]]
            for i,line in enumerate(pred):
                any_e=[False]*len(METHODS)
                times=[e['time_s'] for e in r['clients'] if e['actor']==c.ref.ACTORS[i]]
                require(times==[t for t,k,op,code in events if k==i])
                for t,(answers,weights) in zip(times,line,strict=True):
                    if t>=end:
                        continue
                    lanes[i].append((t,answers))
                    q=target(ts,labels,i,t)
                    bit=1<<q
                    for name,v in zip(MODELS,weights,strict=True):
                        tot=sum(v)
                        require(abs(tot-10**8)<=3)
                        err=round(1e6*sum((x/tot-(j==q))**2 for j,x in enumerate(v)))
                        high=100*max(v)>=95*tot
                        cal[f'{m}/{name}'].update(n=1,brier=err,high=int(high),
                                            wrong=int(high and v.index(max(v))!=q))
                    for j,(rule,mask) in enumerate(zip(METHODS,answers,strict=True)):
                        hit=mask==bit
                        bad=not mask&bit
                        any_e[j]|=bad
                        for s in (src,'all'):
                            stats[f'{s}/{m}/{rule}/q{q}'].update(n=1,h=int(hit),e=int(bad))
                if i==0:
                    for j,rule in enumerate(METHODS):
                        session[m+'/'+rule].update(n=1,false=int(any_e[j]))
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
                    old=any(z[1]==bit for z in w) and all(z[1]&bit for z in w)
                    for s in (src,'all'):
                        windows[f'{s}/{m}/{rule}/q{q}'].update(n=1,first=int(bool(w) and masks[0]==bit),
                              hit=int(bit in masks),empty=int(not w),clean=int(good),e=int(bad),
                              gain=int(good and not old),lost=int(old and not good))
    return dict(returns=stats,windows=windows,cal=cal,sessions=session,stress=stress)


def audit(doc,smoke=False):
    ref=load('results464c.json')['by']
    for k,row in doc['stress'].items():
        m,name,lab=k.split('/')
        require(row['h']+row['e']<=row['n'])
        if not smoke and name in ('symbol','forward') and 'after' not in lab:
            old=ref[f'all/odd/{m}/{name}/{lab}']
            require(all(old[b]==v for b,v in row.items()))
    if smoke:
        return
    for m in MODES:
        for name in METHODS:
            require(doc['sessions'][m+'/'+name]['n']==276)
            if name in MODELS:
                require(doc['cal'][m+'/'+name]['n']==204783)
            for q,n in enumerate([809,1049,628,358,191,81]):
                w=doc['windows'][f'all/{m}/{name}/q{q}']
                base=doc['windows'][f'all/{m}/forward/q{q}']
                require(w['n']==n and w['clean']+w['e']+w['empty']<=n)
                require(w['clean']-base['clean']==w['gain']-w['lost'])


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode = sys.argv[1]
    result = HERE/'results464d.json'
    if mode=='--audit':
        doc = load(result.name)
        require(doc['seal']==load('seal464d.json'))
        audit(doc)
        print('checked saved counts')
        return
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal464d.json').exists())
    smoke = mode=='--smoke'
    records,pins,training = capture(smoke)
    if smoke:
        audit(score(records,pins,training,True),True)
        print('training shapes checked',len(records))
        return
    meta = dict(rules=list(METHODS),modes=list(MODES),synthetic=192,archive=276)
    seal = commit(pins,meta,'seal464d.json') if mode=='--collect' else load('seal464d.json')
    require(seal['blocks']==len(records) and seal['observations']==seal_digest(pins)
            and all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(records,pins,training,False))
    audit(doc)
    if mode=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print([doc['windows'][f'all/full/{name}/q5']['clean'] for name in METHODS])


if __name__=='__main__':
    main()
