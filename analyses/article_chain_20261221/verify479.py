"""Reconstruct the numerical decisions, admissible service codes, receipts
and observation commitment of 479 without the predictor, SQL or any archive.
Timing is checked by bounds on aggregates, not by regenerating clock stamps.
"""
from collections import Counter, defaultdict
from copy import deepcopy
from functools import lru_cache
from itertools import product
import os
from pathlib import Path
from random import Random
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import digest, size

REV='5b6f282e2dd5f1a4270455e80b83fa36e3500570'
FINGERPRINT='14706f8db35f872addffad09ff464742329b73a333ca88e127fd508c5e9becc8'
RULES='open copy last few block limit phase stale cold'.split()
VIEWS='distinct same needed swap lost mixed partial prior other reverse bridge contract'.split()
NO_PHASE={'open','copy','few','limit'}
ROW='n h e both ok base removed added stop'
PAIR='n h same e eligible saved'
X=range(6)
ROW_ID=(0,0,0,1,1,1)
COL_ID=(0,1,2,0,1,2)
STATUS=(1,0,0,1,0,0)
DENY=(-1,)*6
LIMIT=250_000_000


def resolutions(z,out,target):
    # A value is forced iff there is no pair with the same observation
    # and a distinct target. The public failure -1 is an observation too.
    result=list(target)
    for i,j in product(X,X):
        if (z[i],out[i])==(z[j],out[j]) and target[i]!=target[j]:
            result[i]=None
    return tuple(result)


def exposure(z,out):
    return 6-resolutions(z,out,ROW_ID).count(None)


def baseline(z,f,allowed):
    # 478 common refinement by Warshall reachability, including prior knowledge.
    graph=[{j for j in X if z[j]==z[i] and
            (allowed[i]==allowed[j] or f[i]==f[j])} for i in X]
    for k,i in product(X,X):
        if k in graph[i]:
            graph[i]|=graph[k]
    common=tuple(map(min,graph))
    return (32 if len(set(common))<len(set(zip(z,f))) else 1),common


@lru_cache(maxsize=None)
def selections(z,f,allowed):
    # Enumerate assignments to all six items independently, including
    # voluntary refusal. Keep only functions of (prior, export). Minimise
    # refused inputs first, without using the receiver's cell intersections.
    links=[(i,j) for i in X for j in range(i) if (z[i],f[i])==(z[j],f[j])]
    valid=[out for out in product(*(a+(-1,) for a in allowed))
           if all(out[i]==out[j] for i,j in links)]
    lost=min(o.count(-1) for o in valid)
    served=[o for o in valid if o.count(-1)==lost]
    first=min(served)
    few=min(served,key=lambda o:(len(set(o)),o))
    safe=min(served,key=lambda o:(exposure(z,o),len(set(o)),o))
    return first,few,safe


def setup(seed,v,role,old=False):
    rng=Random(f'479/service/{seed}')
    labels=rng.sample(range(100,999),6)
    names=rng.sample(range(10,99),5)
    z=STATUS if v=='prior' else (0,)*6
    kind=(COL_ID,tuple(X))[role]
    if v in ('same','needed','mixed','other','contract'):
        kind=tuple(X)
    elif v=='reverse' or (v=='swap' and old):
        kind=(tuple(X),COL_ID)[role]
    elif v=='partial' and role:
        kind=(0,1,2,0,1,3)
    elif v=='bridge' and not role:
        kind=(0,)*6
    f=tuple(labels[i] for i in kind)
    choices=[]
    for i,(a,b) in enumerate(zip(ROW_ID,COL_ID,strict=True)):
        if v=='needed' or (v=='contract' and not old):
            ids=(a,)
        elif v=='mixed' and i in (0,4):
            ids=(b+2,)
        elif v=='bridge':
            ids=((0,1),(1,2),(0,2))[b]
        else:
            ids=(a,b+2)
        choices.append(tuple(names[j] for j in ids))
    return z,f,tuple(choices)


def decision(task,r,missing):
    z,f,allowed=task
    if missing and r not in ('open','copy'):
        return (None if r in NO_PHASE else 33),DENY,DENY,True
    if r=='last':
        flag,out=baseline(z,f,allowed)
        return flag,out,selections(z,out,allowed)[0],False
    first,few,safe=selections(z,f,allowed)
    if r in ('open','copy'):
        return None,f,first,False
    if r in ('few','limit'):
        codes=few if r=='few' else safe
        return None,codes,codes,False
    observed=exposure(z,f)
    require(exposure(z,DENY)<=exposure(z,safe)<=observed,'postprocessing')
    if observed==exposure(z,DENY):
        return 1,f,first,False
    flag=32 if exposure(z,safe)<observed else 33
    if r=='block':
        return flag,DENY,DENY,True
    return flag,safe,safe,False


@lru_cache(maxsize=1)
def oracle():
    by,pairs=defaultdict(Counter),defaultdict(Counter)
    rng=Random('479/order/False')
    cases=list(product(range(12),VIEWS))
    rng.shuffle(cases)
    pins=[]
    for seed,v in cases:
        outcomes={}
        target=STATUS if v=='other' else ROW_ID
        for role in rng.sample([0,1],2):
            live=setup(seed,v,role)
            prior=setup(seed,v,role,True)
            z,_,allowed=live
            answers={}
            for r in RULES:
                mask,out,codes,stop=decision(prior if r=='stale' else live,r,v=='lost')
                learned=resolutions(z,out,target)
                for i in X:
                    accepted=int(codes[i] in allowed[i]) if role==0 else 0
                    receipt=(accepted,learned[i] if role else None)
                    answers[i,r]=(mask,out[i],stop,receipt)
                    ok=learned[i] is not None if role else bool(accepted)
                    outcomes[role,i,r]=(mask,ok,stop)
            for i in rng.sample(list(X),6):
                out={r:answers[i,r] for r in rng.sample(RULES,len(RULES))}
                pins.append(digest((seed,v,role,i,z[i],target[i],out)))
        for i,r in product(X,RULES):
            k=v+'/'+r
            for q,label in enumerate((1,32)):
                flag,valid,stop=outcomes[q,i,r]
                base=outcomes[q,i,'open'][1]
                by[f'{k}/q{q*5}'].update(n=1,h=int(flag==label),e=int(flag==33-label),
                    both=int(flag==33),ok=int(valid),base=int(base),stop=int(stop),
                    added=int(valid and not base),removed=int(base and not valid))
            a,w,_=outcomes[0,i,r]
            b,p,_=outcomes[1,i,r]
            eligible=all(outcomes[q,i,'open'][1] for q in (0,1))
            pairs[k].update(n=1,h=int((a,b)==(1,32)),same=int(a==b),
                e=int(a==32 or b==1),eligible=int(eligible),saved=int(eligible and w and not p))
    require(len(pins)==1728,'schedule')
    return by,pairs,digest(pins)


def total(rows):
    out=Counter()
    for row in rows:
        out.update(row)
    return out


def intersection(x,a,b,n,key):
    require(max(0,a+b-n)<=x<=min(a,b),key)


def validate(doc):
    s=doc['seal']
    require(set(doc)=={'seal','by','pairs','clock'} and s['n']==6 and s['blocks']==1728 and
            s['permutations']==12 and s['views']==VIEWS and s['rules']==RULES,'design')
    expected,joint,pin=oracle()
    require(s['observations']==pin,'reconstructed numerical commitment')
    by,pairs,clock=(doc[x] for x in ('by','pairs','clock'))
    require(set(by)==set(expected) and set(pairs)==set(joint) and set(clock)==set(RULES),'keys')
    for key,p in pairs.items():
        size(p,PAIR+' early strict done timely full',key)
        require(numbers(p,PAIR)==numbers(joint[key],PAIR),(key,'logical pairs'))
        v,r=key.split('/')
        n=p['n']
        require(n==72 and p['strict']<=p['early']<=p['h']<=n-p['e'],key)
        require(p['full']<=p['timely']<=p['done']<=p['saved']<=p['eligible']<=n,key)
        a,b=[by[key+'/'+q] for q in ('q0','q5')]
        for q,x in zip(('q0','q5'),(a,b),strict=True):
            k=key+'/'+q
            size(x,ROW+' own early strict finish',k)
            require(numbers(x,ROW)==numbers(expected[k],ROW),(k,'logical outcomes'))
            require(x['n']==n and x['finish']<=n and
                    x['h']+x['e']+x['both']==(0 if r in NO_PHASE else n),k)
            require(x['strict']<=x['early']<=x['own']<=x['h'] and
                    x['ok']==x['base']-x['removed']+x['added'],k)
            if r in ('phase','cold'):
                other=by[f'{v}/limit/{q}']
                require(numbers(x,'ok base removed added')==numbers(other,'ok base removed added'),k)
        intersection(p['eligible'],a['base'],b['base'],n,key)
        intersection(p['saved'],a['base']-a['removed'],b['removed'],n,key)
        require(p['done']<=min(a['finish'],b['finish']) and
                p['saved']-p['done']<=2*n-a['finish']-b['finish'],key)
        for f,g in [('early','timely'),('strict','full')]:
            intersection(p[f],a[f],b[f],n,key)
            if p['h']==n:
                intersection(p[g],p[f],p['done'],n,key)
            for x in (a,b):
                if x['h']==n:
                    require(p[g]<=x[f],key)
        require(p['early']-p['strict']<=a['early']-a['strict']+b['early']-b['strict'],key)
    for r,t in clock.items():
        size(t,'n prep apply receipt equal early strict own finish',r)
        y=total(by[f'{v}/{r}/{q}'] for v,q in product(VIEWS,('q0','q5')))
        p=total(pairs[v+'/'+r] for v in VIEWS)
        n=t['n']
        require(n==y['n']==2*p['n']==1728 and y['finish']==t['finish'],r)
        require(t['strict']<=t['early']<=t['own']<=n-t['equal'],r)
        require(t['prep']>0 and 0<t['apply']<=t['receipt'] and
                (n-t['finish'])*LIMIT<=t['receipt'] and
                (n-t['equal']-t['own'])*LIMIT<=t['apply'],r)
        require(t['own']>=t['finish']-t['equal'],r)
        for f in ('own','early','strict'):
            intersection(y[f],y['h'],t[f],n,r)
        for f,g in [('early','timely'),('strict','full')]:
            require(2*p[g]<=t[f] and p['done']-p[g]<=n-t[f],r)
            require(2*p[f]<=y[f] and p['h']-p[f]<=y['h']-y[f],r)
        require(p['timely']-p['full']<=t['early']-t['strict'],r)
        require(y['early']-y['strict']<=t['early']-t['strict'] and
                y['own']-y['early']<=t['own']-t['early'],r)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=source('479',REV,'receiver',extra=('capture476.py','@phase_effect478.py'))
    validate(d)
    edits=[('by','other/limit/q5','ok'),('by','bridge/open/q0','stop'),
           ('by','prior/phase/q5','base'),('by','swap/stale/q0','h'),
           ('by','contract/stale/q0','removed'),('by','lost/phase/q5','both'),
           ('by','mixed/few/q5','added'),('by','same/block/q0','e'),
           ('pairs','distinct/phase','eligible'),('pairs','partial/limit','saved'),
           ('pairs','distinct/phase','done'),('pairs','lost/limit','strict'),
           ('clock','open','finish'),('clock','copy','equal'),
           ('by','distinct/phase/q0','finish'),('seal','observations',None),
           ('seal','permutations',None)]
    for tab,key,f in edits:
        bad=deepcopy(d)
        if tab=='seal':
            bad[tab][key]=11 if key=='permutations' else '0'*64
        elif f=='equal':
            bad[tab][key][f]=1728
        else:
            bad[tab][key][f]+=1
        try:
            validate(bad)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',tab,key,f))
    require(digest(d)==FINGERPRINT,'aggregates')
    print('479: 864 pairs x 9 rules, numerical commitment reproduced,',len(edits),'alterations rejected.')
    print('rule W P eligible saved done timely full')
    for r in RULES:
        ok=[sum(d['by'][f'{v}/{r}/{q}']['ok'] for v in VIEWS) for q in ('q0','q5')]
        p=total(d['pairs'][v+'/'+r] for v in VIEWS)
        print(r,*ok,*numbers(p,'eligible saved done timely full'))


if __name__=='__main__':
    main()
