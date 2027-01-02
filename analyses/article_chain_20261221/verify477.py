"""Reconcile local 477 aggregates without running executors or opening archives."""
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

REV='fe41ccf21ef63d8b7e621009f71cced0491eb112'
RULES='open copy carry defer stable active joint two stale late protect bound live'.split()
CODES='full gap none'.split()
ROUTES='stay move pause resume'.split()
PROFILES='GOXGOD GOXGOLH GOOOOD GOOCHJHC'.split()
# 1: always previous consumer; 2: always a different one; 3: either.
KINDS=dict(fixed=(1,2),variable=(1,3),reserve=(3,3),same=(1,1),
           reversed=(2,1),replaced=(1,2),lost=(1,2),reroute=(1,2))
OBS='n h e given ok exact wrong switch'
PAIR='n h e both both_sent both_held same'
TECH='n depend changed support covers'
TIME='strict whole own before'
LIMIT=250_000_000


def mixed(h,c,r,v):
    # Independently enumerate which owner is reached. The offsets for the
    # physical copy within each owner cannot affect this result.
    rng=Random(f'477/program/{h}/{c}/{r}/{v}')
    rng.sample(range(100,999),2)
    a,b=rng.randrange(1,16,2),rng.randrange(16)
    for _ in range(3):
        indexes=list(range(16))
        rng.shuffle(indexes)
    values=[1+indexes[(i*a+b)%16]//8 for i in range(16)]
    require(Counter(values)=={1:8,2:8},(h,c,r,v))
    return values


def expected(rule,v,q,possible,endpoints):
    if rule in ('open','copy'):
        return 0
    if rule=='stale' and v in ('replaced','lost','reroute'):
        return 3-possible
    if v=='lost':
        return 3
    if v=='reroute' and rule not in ('bound','late','live'):
        return 3-possible
    if rule in ('active','live'):
        return 2 if possible&2 else 1
    if rule=='two':
        return endpoints
    return possible


@lru_cache(maxsize=1)
def oracle():
    # For 10 rules the entire logical result follows from the design.
    # Carry/defer use private training lines. Joint uses defer on mixed
    # and lost observations, checked separately below.
    by,split,pairs,tech=(defaultdict(Counter) for _ in range(4))
    for v,h,c,r in product(KINDS,PROFILES,CODES,ROUTES):
        mixed_targets=mixed(h,c,r,v)
        for rule in RULES:
            if rule in ('carry','defer') or rule=='joint' and v in ('lost','reserve','variable'):
                continue
            masks=[]
            gives=[]
            for q,possible in enumerate(KINDS[v]):
                path=mixed_targets if possible==3 else [possible]*16
                mask=expected(rule,v,q,possible,path[0]|path[-1])
                truth=1<<q
                give=mask!=2 and not (rule=='protect' and mask==3)
                k=f'{v}/{rule}/q{q}'
                t=Counter(n=16,h=16*(mask==truth),e=16*int(mask in (1,2) and mask!=truth),
                          given=16*give,ok=16*(give==(q==0)),exact=path.count(mask),
                          wrong=path.count(3-mask) if mask in (1,2) else 0,switch=path.count(2))
                by[k].update(t)
                split[f'{c}/{rule}/q{q}'].update(t)
                tech[k].update(n=16,depend=16*(possible==3),changed=16*(possible==2),
                               support=16*(mask==possible),covers=16*(mask&possible==possible))
                masks.append(mask)
                gives.append(give)
            a,b=masks
            left,right=gives
            pairs[v+'/'+rule].update(n=16,h=16*(a==1 and b==2),e=16*(a==2 or b==1),
                both=16*(left and not right),same=16*(a==b),both_sent=16*(left and right),
                both_held=16*(not left and not right))
    return by,split,pairs,tech


def total(rows):
    a=Counter()
    for row in rows:
        a.update(row)
    return a


def interval(both,a,b,n,key):
    require(max(0,a+b-n)<=both<=min(a,b),key)


def one(row,n,rule,q,key):
    size(row,OBS+' '+TIME,key)
    require(row['n']==n and row['h']+row['e']<=n and row['exact']+row['wrong']<=n,key)
    require(row['whole']<=row['strict']<=row['own']<=row['h'],key)
    require(row['given']<=n and row['before']<=row['ok']==
            (row['given'] if q==0 else n-row['given']),key)
    if rule not in RULES[:2]:
        require(row['exact']+row['wrong']==row['h']+row['e'],key)
        if rule=='protect':
            require(row['given']==(row['h'] if not q else row['e']),key)
        else:
            require(n-row['given']==(row['h'] if q else row['e']),key)
        require(row['strict']<=row['before'],key)
    if rule in ('carry','defer','joint'):
        require(row['h']+row['e']==n,key)


def validate(doc):
    s=doc['seal']
    require(set(doc)=={'by','pairs','tech','split','time','seal'} and
            s['blocks']==6144 and s['n']==16 and s['views']==list(KINDS) and
            s['rules']==RULES and s['routes']==ROUTES and s['codes']==CODES and
            s['profiles']==PROFILES,'design')
    by,split,pairs,tech,clock=(doc[x] for x in ('by','split','pairs','tech','time'))
    require(set(by)==set(tech)=={f'{v}/{r}/q{q}' for v,r,q in product(KINDS,RULES,'01')},'roles')
    require(set(split)=={f'{c}/{r}/q{q}' for c,r,q in product(CODES,RULES,'01')},'loss')
    require(set(pairs)=={f'{v}/{r}' for v,r in product(KINDS,RULES)},'pairs')
    require(set(clock)=={f'{c}/{r}' for c,r in product(ROUTES,RULES)},'timings')
    for tab,expected_rows,fields in zip((by,split,pairs,tech),oracle(),(OBS,OBS,PAIR,TECH),strict=True):
        for key,row in expected_rows.items():
            if tab is split and '/joint/' in key:
                continue
            require(numbers(tab[key],fields)==numbers(row,fields),(key,'enumeration',fields))
    for v,r in product(KINDS,RULES):
        key=v+'/'+r
        p=pairs[key]
        size(p,PAIR+' strict whole before start',key)
        n=p['n']
        require(n==768 and p['whole']<=p['strict']<=p['h']<=n-p['e'],key)
        require(p['start']<=p['before']<=p['both']<=n and p['start']>=p['whole'],key)
        a,b=[by[key+'/q'+q] for q in '01']
        for q,x in enumerate((a,b)):
            k=key+'/q'+str(q)
            one(x,n,r,q,k)
            t=tech[k]
            size(t,TECH,k)
            pt=KINDS[v][q]
            require(t['n']==n and t['depend']==n*(pt==3) and t['changed']==n*(pt==2),k)
            require(x['switch']==t['changed']+t['depend']//2 and
                    t['support']<=t['covers']<=n-x['wrong'],k)
            if r in ('carry','defer','joint'):
                require(t['support']==t['covers']==(x['exact'] if pt!=3 else 0),k)
                if pt==3:
                    require(x['exact']==x['wrong']==n//2,k)
            if r in ('carry','defer'):
                require(numbers(x,'h e given ok')==numbers(by[f'fixed/{r}/q{q}'],'h e given ok'),k)
            if r=='joint' and (v=='lost' or pt==3):
                require(numbers(x,OBS)==numbers(by[f'{v}/defer/q{q}'],OBS),k)
        for f in ('h','whole','strict','before'):
            interval(p[f],a[f],b[f],n,(key,f))
        require(max(a['e'],b['e'])<=p['e']<=a['e']+b['e'],key)
        require(p['both']+p['both_sent']==a['given'] and
                p['both']+p['both_held']==n-b['given'],key)
        require(p['same']<=p['both_sent']+p['both_held']<=n,key)
        if v in ('same','reserve') or (v=='lost' and r!='stale') or r in ('open','copy','carry','defer'):
            require(p['same']==n and p['both']==p['h']==0,key)
        if r=='joint':
            require(p['h']==p['both']==n-p['e'] and p['strict']==p['before'] and
                    p['whole']==p['start'],key)
    for r in RULES:
        all_roles=Counter()
        for q in (0,1):
            x=total(by[f'{v}/{r}/q{q}'] for v in KINDS)
            part=[split[f'{c}/{r}/q{q}'] for c in CODES]
            for c,row in zip(CODES,part,strict=True):
                one(row,2048,r,q,(c,r,q))
            require(x==total(part),(r,q,'loss marginals'))
            all_roles.update(x)
        clocks=[clock[f'{route}/{r}'] for route in ROUTES]
        for t in clocks:
            size(t,'n prep_ns dispatch_ns apply_ns finish_ns early end_to_end finished',r)
            require(t['n']==3072 and t['end_to_end']<=t['early']<=t['n'],r)
            require(0<t['dispatch_ns']<=t['apply_ns']<=t['finish_ns'] and t['prep_ns']>0,r)
            require(t['finished']<=t['n'] and (t['n']-t['finished'])*LIMIT<=t['finish_ns'],r)
        time=total(clocks)
        require(time['n']==all_roles['n']==12288 and
                all_roles['strict']<=all_roles['before']<=time['early'] and
                all_roles['whole']<=time['end_to_end'],r)
        interval(all_roles['strict'],all_roles['h'],time['early'],time['n'],r)
        interval(all_roles['whole'],all_roles['h'],time['end_to_end'],time['n'],r)
        interval(all_roles['before'],all_roles['ok'],time['early'],time['n'],r)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=source('477',REV,'continuation',extra=('capture476.py','@phase_transfer476.py',
        '@phase_gap476d.py','capture471.py','@phase_handoff469.py',
        '@phase_pending467b.py','@phase_scope467.py'))
    validate(d)
    edits=[('by','fixed/bound/q0','h'),('tech','variable/two/q1','support'),
           ('pairs','reserve/protect','both'),('pairs','lost/stale','same'),
           ('pairs','reroute/stable','e'),('by','replaced/live/q1','given'),
           ('by','fixed/carry/q0','strict'),('time','stay/open','n'),
           ('split','full/defer/q1','own'),('by','same/copy/q1','wrong')]
    for tab,key,f in edits+[('seal','profiles',0),('by','reversed/stable/q0',None)]:
        bad=deepcopy(d)
        if tab=='seal':
            bad[tab][key][f]=PROFILES[1]
        elif f is None:
            bad[tab][key]=bad[tab]['fixed/stable/q0']
        else:
            bad[tab][key][f]+=1
        try:
            validate(bad)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',tab,key,f))
    require(digest(d)=='46c6847180d5e46e726e62e5a3ab041582d76e2e287ef0d32b648bb0abc789a1','aggregates')
    print('477: 6144 pairs x 13 rules, 12 alterations rejected. Aggregate audit only.')


if __name__=='__main__':
    main()
