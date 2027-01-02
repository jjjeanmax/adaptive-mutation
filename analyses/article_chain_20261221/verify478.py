"""Reconcile 478 by transitive closure over the public domain of 16 values.

No recipient, predictor, training data or raw archive is opened. History is
checked as a balanced marginal only, not as individual profile predictions.
The aggregate time bounds cannot reproduce the individual clock readings.
"""
from collections import Counter, defaultdict
from copy import deepcopy
from functools import lru_cache
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import digest, size

REV='1840f6200df578b2c3b63fb948be2baac3724235'
RULES='open copy history size stale direct approved common phase joint'.split()
VIEWS='alias mix partial same legit exchange missing chain side combined'.split()
PROFILES='GOXGOD GOXGOR GOXGO GGOR'.split()
CODES=['full','none']
ROLES=['q0','q5']
NO_PHASE={'open','copy','approved','common'}
ROW='n h e unsure ok base removed added stop'
PAIR='n h e same comparable joint_ok'
LIMIT=250_000_000
X=range(16)


def relation(*tables):
    return [{j for j in X if all(t[i]==t[j] for t in tables)} for i in X]


def closure(a,b):
    # Warshall reachability. Members of a row have the same possible output.
    reach=[x|y for x,y in zip(a,b,strict=True)]
    for k,i in product(X,X):
        if k in reach[i]:
            reach[i]|=reach[k]
    require(all(reach[i]==reach[j] for i in X for j in reach[i]),'closure')
    return reach


def recover(partition,need):
    return {i for i in X if len({need[j] for j in partition[i]})==1}


def design(v):
    # Labels of F are an injective recoding. Only equality matters here.
    b=[x>>1 for x in X]
    a=[x>>2 for x in X]
    w=[x>>3 for x in X]
    p=[k&1 for k in b]
    z=[(a[x]^p[x])&1 for x in X] if v in ('side','combined') else [0]*16
    pair=[(w[x],p[x]) for x in X]
    chain=[(k+1)>>1 for k in b]
    if v=='legit':
        a=w=b
    f={'alias':(a,pair),'mix':(a,b),'partial':(a,[u if u[0] else (0,0) for u in pair]),
       'same':(b,b),'legit':(b,b),'exchange':(a,b),'missing':(a,b),
       'chain':(chain,chain),'side':(a,w),'combined':(a,pair)}[v]
    return relation(z),relation(z,a),[relation(z,t) for t in f],(w,p)


def rules(v,r,i,old,prior,allowed,requests):
    f=requests[i]
    if r in ('open','copy'):
        return 0,f,False
    if r=='approved':
        return 0,allowed,False
    if r=='history':
        return old,f if old==1 else prior,old!=1
    if v=='missing':
        return 0 if r=='common' else 33,prior,True
    check=requests[1-i] if v=='exchange' and r=='stale' else f
    if r=='size':
        def count(t):
            return len(set(map(frozenset,t)))
        extra=count(check)>count(allowed)
    else:
        # A requested partition is admissible exactly when taking the
        # common coarsening leaves its classes unchanged.
        extra=closure(allowed,check)!=check
    mask=32 if extra else 1
    if r in ('direct','stale','size'):
        return mask,prior if extra else f,extra
    if r=='common':
        mask=0
    if r=='joint' and mask!=old:
        mask=33
    return mask,closure(allowed,f),False


@lru_cache(maxsize=1)
def oracle():
    by,split,pairs=[defaultdict(Counter) for _ in range(3)]
    for v in VIEWS:
        prior,allowed,requests,needs=design(v)
        base=[recover(requests[i],needs[i]) for i in (0,1)]
        dual=base[0]&base[1]
        # In each code stratum, two predictions per class, common to
        # both roles and all inputs. Assignment to histories is immaterial.
        for r,c,old in product(RULES,CODES,(1,32)):
            keys=v+'/'+r
            masks=[]
            valid=[]
            for i,truth in enumerate((1,32)):
                mask,output,stop=rules(v,r,i,old,prior,allowed,requests)
                ok=recover(output,needs[i])
                vals=dict(n=32,h=32*(mask==truth),e=32*(mask in (1,32) and mask!=truth),
                          unsure=32*(mask==33),ok=2*len(ok),base=2*len(base[i]),
                          removed=2*len(base[i]-ok),added=2*len(ok-base[i]),stop=32*stop)
                by[keys+'/'+ROLES[i]].update(vals)
                split[f'{c}/{r}/{ROLES[i]}'].update(vals)
                masks.append(mask)
                valid.append(ok)
            a,b=masks
            pairs[keys].update(n=32,h=32*(a==1 and b==32),e=32*(a==32 or b==1),
                               same=32*(a==b),comparable=2*len(dual),
                               joint_ok=2*len((dual&valid[0])-valid[1]))
    return by,split,pairs


def intersection(x,a,b,n,key):
    require(max(0,a+b-n)<=x<=min(a,b),key)


def total(rows):
    out=Counter()
    for row in rows:
        out.update(row)
    return out


def validate(doc):
    s=doc['seal']
    require(set(doc)=={'seal','by','split','pairs','timing'} and
            s['n']==16 and s['blocks']==2560 and s['rules']==RULES and s['views']==VIEWS
            and s['profiles']==PROFILES and s['codes']==CODES,'design')
    by,split,pairs,timing=[doc[t] for t in ('by','split','pairs','timing')]
    for tab,ref in zip((by,split,pairs),oracle(),strict=True):
        require(set(tab)==set(ref),'keys')
        for key,row in tab.items():
            fields=PAIR if tab is pairs else ROW
            require(numbers(row,fields)==numbers(ref[key],fields),(key,'logical'))
            if tab is pairs:
                continue
            size(row,ROW+' strict own early delivered complete',key)
            n=row['n']
            require(row['h']+row['e']+row['unsure']==(0 if key.split('/')[1] in NO_PHASE else n),key)
            require(row['strict']<=min(row['own'],row['early'])<=max(row['own'],row['early'])<=row['h'],key)
            require(row['ok']==row['base']-row['removed']+row['added'] and row['complete']<=n,key)
            intersection(row['delivered'],row['ok'],row['complete'],n,key)
    for key,p in pairs.items():
        size(p,PAIR+' strict saved ahead',key)
        a,b=[by[key+'/'+q] for q in ROLES]
        n=p['n']
        intersection(p['strict'],a['strict'],b['strict'],n,key)
        require(p['strict']<=p['h'] and p['ahead']<=p['saved']<=p['joint_ok']<=p['comparable'],key)
        require(p['saved']<=min(a['delivered'],b['complete']-b['delivered']) and
                p['joint_ok']-p['saved']<=2*n-a['complete']-b['complete'],key)
        if p['h']==n:
            intersection(p['ahead'],p['saved'],p['strict'],n,key)
    require(set(timing)==set(RULES),'clock keys')
    for r,t in timing.items():
        size(t,'n start_ns apply_ns receipt_ns whole early own finish',r)
        y=Counter()
        for q in ROLES:
            role=total(by[f'{v}/{r}/{q}'] for v in VIEWS)
            require(role==total(split[f'{c}/{r}/{q}'] for c in CODES),(r,q,'marginals'))
            y.update(role)
        n=t['n']
        require(n==y['n']==2560 and t['finish']==y['complete'],r)
        require(0<t['apply_ns']<=t['start_ns']<=t['receipt_ns'] and
                (n-t['finish'])*LIMIT<=t['receipt_ns'],r)
        require(t['whole']<=min(t['own'],t['early'])<=max(t['own'],t['early'])<=n,r)
        for k,f in [('whole','strict'),('own','own'),('early','early')]:
            intersection(y[f],y['h'],t[k],n,r)
        pair=total(pairs[f'{v}/{r}'] for v in VIEWS)
        require(2*pair['ahead']<=t['whole'] and pair['saved']-pair['ahead']<=n-t['whole'],r)
        require(2*pair['strict']<=y['strict'] and
                pair['h']-pair['strict']<=y['h']-y['strict'],r)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=source('478',REV,'effect',extra=('capture476.py','@phase_transfer476.py','@phase_gap476d.py'))
    validate(d)
    edits=[('by','side/approved/q5','added'),('by','chain/phase/q0','ok'),
           ('by','alias/size/q5','e'),('by','legit/common/q5','removed'),
           ('by','exchange/stale/q0','stop'),('by','missing/joint/q5','unsure'),
           ('split','full/history/q0','own'),('pairs','partial/common','comparable'),
           ('pairs','mix/direct','saved'),('pairs','alias/phase','strict'),
           ('timing','open','finish'),('by','same/phase/q0','delivered'),
           ('by','combined/phase/q5','base'),('seal','views',0)]
    for tab,k,f in edits:
        bad=deepcopy(d)
        if tab=='seal':
            bad[tab][k][f]=VIEWS[-1]
        else:
            bad[tab][k][f]+=1
        try:
            validate(bad)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',tab,k,f))
    require(digest(d)=='a60c6fe8388b4a22df4882ee9e4c37f5f0cd0e9cc102e3c0112d9ed7cfc11dfb','aggregates')
    print('478: 1280 pairs x 10 rules,',len(edits),'alterations rejected.')
    print('rule W P comparable joint_ok saved ahead')
    for r in RULES:
        valid=[sum(d['by'][f'{v}/{r}/{q}']['ok'] for v in VIEWS) for q in ROLES]
        p=total(d['pairs'][v+'/'+r] for v in VIEWS)
        print(r,*valid,*numbers(p,'comparable joint_ok saved ahead'))


if __name__=='__main__':
    main()
