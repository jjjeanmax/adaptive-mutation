"""Paired local dispatch on existing numeric symbols with a separate producer."""
from collections import Counter,defaultdict
from pathlib import Path
from random import Random
import json
import sqlite3
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture482a import trained,material,require,seal_digest,commit,load,QUESTIONS
from capture481a import join
from capture481c import quant
from phase_mail482 import MailService,MODES

LIMIT=250_000_000
ACTIONS=('phase','direct')
TESTS={'base':(None,'phase','clean'),'plain':(None,'direct','clean')}
for name in (*QUESTIONS,*MODES[1:]):
    for method in ACTIONS:
        TESTS[name+'_'+method]=((name if name in QUESTIONS else 'value'),
                                method,(name if name in MODES else 'clean'))
ORDER=('open','copy',*TESTS)
CLOCK=('start','take','issued','edge','committed')


def smaller(h,n):
    if n==0:
        return ('',None)
    return (h[0][-n:],h[1])


def samples(public,raw,stop):
    stages,labels=raw
    lines=[''.join(o for o,k in row) for row in public]

    def packet(r,i):
        return lines[r][:i],public[r][i][1]

    for j,(q,i,kind,k) in enumerate(join(lines,raw)[0],1):
        t,target=stages[j]
        require(target==q)
        if i is None:
            yield 'miss',q,None
            continue
        op=lines[1][i]
        lag=round((labels[1][i][0]-t)*1e9)
        end=stages[j+1][0] if j+1<len(stages) else stop
        limit=min(LIMIT,round((end-t)*1e9))
        require(0<=lag<limit and q and labels[1][i][1]==q)
        h=packet(1,i)
        if kind!='prior':
            require(kind=='new')
            yield 'solo',q,(op,(('',None),h),lag,limit)
            continue
        require(op==lines[0][k] and labels[0][k][1]==0)
        left=packet(0,k)
        yield 'full',q,(op,(left,h),lag,limit)
        n=min(len(left[0]),len(h[0]))
        yield 'trim',q,(op,(smaller(left,n),smaller(h,n)),0,LIMIT)

    # Natural one-symbol overlaps: first collision per session, role and kind.
    used=set()
    prior=defaultdict(dict)
    j=0
    for i,((o,k),(t,q)) in enumerate(zip(public[1],labels[1],strict=True)):
        while j<len(lines[0]) and labels[0][j][0]<t:
            require(labels[0][j][1]==0)
            code=public[0][j][1]
            if j and code is not None:
                prior[lines[0][j-1:j+1]][code]=j
            j+=1
        if not (i and q and k is not None):
            continue
        suffix=lines[1][i-1:i+1]
        for kind in ('same','different'):
            if (q,kind) in used:
                continue
            p=max((pos for code,pos in prior[suffix].items()
                   if (k==code)==(kind=='same')),default=None)
            if p is None:
                continue
            used.add((q,kind))
            a,b=smaller(packet(0,p),1),smaller(packet(1,i),1)
            require(a[0]==b[0] and len(a[0])==1 and (a==b)==(kind=='same'))
            yield kind,q,(o,(a,b),0,LIMIT)


def dispatch(svc,model,reader,op,profiles,value,rng):
    previous=tuple(k for ops,k in profiles)
    available=tuple(k is not None for k in previous)
    past=tuple(s for s,k in profiles)
    def estimator(policy,method):
        def prepare(slot):
            h=model.history(past[slot])
            key=model.question(h,op,policy) if policy is not None else None
            if not available[slot]:
                key=None
            def finish(bit):
                return model.predict(h,op,method,key,bit)
            return key,finish
        return prepare
    order=rng.sample(ORDER,len(ORDER))
    data={}
    times={}
    last=0
    for r in order:
        mode='clean'
        action=r
        prepare=None
        if r in TESTS:
            policy,method,mode=TESTS[r]
            prepare=estimator(policy,method)
            action='estimate'
        result=svc.run(1-reader,value,previous,mode,action,prepare)
        require(result['reader']==reader and result['value']==value)
        a,b,c,d,e=times[r]=tuple(result[k] for k in CLOCK)
        require(last<=a<=b<=c<=d<=e)
        last=e
        key,reply,mask,ignored=(result[k] for k in ('key','reply','mask','ignored'))
        expected=None
        if key is not None:
            require(previous[reader] is not None)
            if mode in ('clean','reorder'):
                expected=previous[reader]==key
        require(expected is reply and ignored==3*int(key is not None and mode=='reorder'))
        if action=='estimate':
            require(1<=mask<64)
            data[r]=(key,reply,mask,ignored)
        else:
            require(key is reply is mask is None)
    for name in (*QUESTIONS,*MODES[1:]):
        a,b=(data[name+'_'+m] for m in ACTIONS)
        require(a[:2]==b[:2])
    for m,plain in zip(ACTIONS,('base','plain')):
        val=data['value_'+m]
        require(data['reorder_'+m][:3]==val[:3])
        for gap in ('lost','late'):
            require(data[gap+'_'+m][:3]==(val[0],None,data[plain][2]))
    return (reader,order,data),times


def capture(smoke):
    rng=Random(948202 if smoke else 48202)
    model=trained()
    records,pins,ticks=[],[],[]
    with MailService() as svc:
        for index,(src,public,raw,stop) in enumerate(material(False)):
            if src!='r06':
                continue
            for kind,q,item in samples(public,raw,stop):
                times=[]
                outcomes=[]
                if item is not None:
                    op,pair,lag,limit=item
                    flip=rng.randrange(2)
                    profiles=pair[::-1] if flip else pair
                    value=rng.randrange(1,10**9)
                    readers=[1-flip] if kind=='solo' else rng.sample((0,1),2)
                    for reader in readers:
                        logic,time=dispatch(svc,model,reader,op,profiles,value,rng)
                        outcomes.append(logic)
                        times.append(time)
                    row=index,kind,q,item,flip,value,outcomes
                else:
                    row=index,kind,q,None,None,None,[]
                records.append((row,times))
                pins.append(seal_digest(row))
                ticks.append(seal_digest(times))
            if smoke:
                break
    return records,pins,ticks


def score(records,pins,ticks):
    counts,entry,by,paired,contrast,links=(defaultdict(Counter) for _ in range(6))
    clocks=defaultdict(list)
    for (row,times),pin,tick in zip(records,pins,ticks,strict=True):
        require(seal_digest(row)==pin and seal_digest(times)==tick)
        index,kind,q,item,flip,number,outputs=row
        counts[kind]['n']+=1
        if kind=='miss':
            for m in TESTS:
                entry[f'{m}/q{q}'].update(n=1,empty=1)
            continue
        op,pair,lag,limit=item
        domains=[]
        for (reader,order,data),time in zip(outputs,times,strict=True):
            role=reader^flip
            truth=q if role else 0
            g=1<<truth
            start_to=min(time[m][3]-time[m][0] for m in ORDER[:2])
            take_to=min(time[m][3]-time[m][1] for m in ORDER[:2])
            clocks['control_route'].append(start_to)
            clocks['control_local'].append(take_to)
            results={}
            for m in TESTS:
                key,reply,mask,ignored=data[m]
                a,b,c,d,e=time[m]
                elapsed=c-a
                clocks[m].append(elapsed)
                hit=int(mask==g)
                error=int(not mask&g)
                before=int(c<d and elapsed<LIMIT)
                own=hit*before
                strict=own*int(elapsed<start_to and c-b<take_to)
                metrics=dict(n=1,h=hit,e=error,before=before,own=own,strict=strict)
                if kind in ('full','solo') and role:
                    fast=int(lag+elapsed<limit)
                    entry[f'{m}/q{q}'].update(**metrics,timed=own*fast,
                            ahead=strict*fast,asked=int(key is not None),
                            received=int(reply is not None))
                if kind!='solo':
                    by[f'{kind}/{m}/q{truth}'].update(**metrics)
                links[m].update(n=1,asked=int(key is not None),received=int(reply is not None),
                                ignored=ignored,reads=1)
                results[m]=mask,metrics
            domains.append(results)
        if kind=='solo':
            require(len(domains)==1)
            continue
        left,right=domains
        for m in TESTS:
            a,x=left[m]
            b,y=right[m]
            if kind=='same':
                require(a==b)
            hit=x['h']*y['h']
            err=max(x['e'],y['e'])
            diag=int(a!=b)
            paired[f'{kind}/{m}/q{q}'].update(n=1,h=hit,e=err,unequal=diag,
                own=x['own']*y['own'],strict=x['strict']*y['strict'])
        for name in ('base',*QUESTIONS,*MODES[1:]):
            phase,direct=(('base','plain') if name=='base' else (name+'_phase',name+'_direct'))
            def pair_stat(m,f):
                u=left[m][1][f]
                v=right[m][1][f]
                return max(u,v) if f=='e' else u*v
            result=contrast[f'{kind}/{name}/q{q}']
            result['n']+=1
            for f in ('h','e','own','strict'):
                delta=pair_stat(phase,f)-pair_stat(direct,f)
                result[f+'_plus']+=delta>0
                result[f+'_minus']+=delta<0
    return dict(counts=counts,entry=entry,by=by,paired=paired,contrast=contrast,
                links=links,ns={k:quant(v) for k,v in clocks.items()})


def audit(d):
    ref=load('results482a.json')
    counts={k:v['n'] for k,v in d['counts'].items()}
    require((counts['miss'],counts['solo'],counts['full'],counts['trim'])==(686,106,1802,1802))
    n=2*(sum(counts.values())-counts['miss'])-counts['solo']
    require(d['seal']['rules']==list(ORDER) and d['seal']['blocks']==sum(counts.values()))
    for r in TESTS:
        require(d['links'][r]['n']==n and d['ns'][r][0]==n)
        refname=r
        if r.startswith(('lost_','late_')):
            refname='base' if r.endswith('phase') else 'plain'
        if r.startswith('reorder_'):
            refname=r.replace('reorder_','value_')
        for q in range(6):
            a=Counter(d['entry'][f'{r}/q{q}'])
            b=Counter(ref['entry'][f'r06/{refname}/q{q}'])
            require(all(a[k]==b[k] for k in ('n','h','e','empty')))
            require(a['ahead']<=a['timed']<=a['own']<=a['h'])
    for k,c in d['paired'].items():
        require(c['strict']<=c['own']<=c['h']<=c['n']-c['e'])
        if k.startswith('same/'):
            require(c['unequal']==c['h']==0)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results482b.json'
    name='seal482b.json'
    mode=sys.argv[1]
    create,smoke=mode=='--collect',mode=='--smoke'
    if mode=='--audit':
        audit(load(result.name))
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    records,pins,ticks=capture(smoke)
    if smoke:
        score(records,pins,ticks)
        print('Technical check',len(pins))
        return
    meta=dict(clock=seal_digest(ticks),rules=list(ORDER),python=sys.version.split()[0],
              sqlite=sqlite3.sqlite_version)
    seal=commit(pins,meta,name) if create else load(name)
    require(seal['observations']==seal_digest(pins))
    doc=dict(seal=seal,**score(records,pins,ticks))
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved=load(result.name)
    audit(saved)
    if create:
        require(saved==doc)
    for part in ('counts','links','seal'):
        require(saved[part]==doc[part])
    for part in ('entry','by','paired','contrast'):
        for k,r in doc[part].items():
            for field in ('n','h','e','empty','unequal','h_plus','h_minus','e_plus','e_minus'):
                require(r.get(field)==saved[part][k].get(field))
    print('482b issued masks, question and delivery counts match. Durations vary.')


if __name__=='__main__':
    main()
