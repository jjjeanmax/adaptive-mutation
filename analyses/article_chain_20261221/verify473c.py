"""Reconcile 473c aggregates locally. No archive access or model replay.

The old pieces are sampled fragments, not independent task starts. A first
service operation preceded by registry calls also qualifies for clipping.
Do not add begin, whole and lost as disjoint samples, or infer timing.
"""
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import digest, reference, size
from verify473 import total

REV = 'bd15b794778b89aa1c87093d4004df2d093498e3'
SOURCES = ('r04','r05','r06')
RULES = ['base','forced','enrolled','safe','simple']
Q = '012345'
TAGS = dict(pieces=Q, whole=Q, begin='01', matched='01', lost=Q, false_start=Q)
FIELDS = 'n h e added lost diff'


def training(table):
    require(set(table)==set(SOURCES),'training sources')
    for i,src in enumerate(SOURCES):
        require(set(table[src])==set('CDOX'),src)
        for op,n in zip('CDOX',[(10,8,36,12),(10,12,36,8),(20,20,72,20)][i],strict=True):
            q='0' if op=='O' else '1'
            size(table[src][op],q,(src,op))
            require(table[src][op][q]==n,(src,op))
            if i==2:
                require(n==sum(table[s][op][q] for s in SOURCES[:2]),op)


def changes(x,b,k):
    size(x,FIELDS,k)
    n,h,e,added,lost,diff=numbers(x,FIELDS)
    require(n==b['n']==b['h']+b['e'] and h+e<=n and diff<=n,k)
    # Base has no undecided cases. Moving a hit to an exclusion is a
    # subset of losing hits. Moving a wrong singleton to another wrong
    # singleton counts as a difference but neither a gain nor a loss.
    gained=h-b['h']+lost
    fixed=b['e']-e+added
    require(0<=added<=lost<=b['h'] and 0<=gained<=fixed<=b['e'],k)
    require(lost+fixed<=diff<=lost+b['e'] and lost-added<=n-h-e,k)
    if '/base/' in k:
        require(diff==0,k)
    if '/lost/safe/' not in k:
        require(h+e==n and lost==added,k)


def starts(tab,old,prior):
    for src,r,q in product(SOURCES,RULES,Q):
        k=f'{src}/whole/{r}/{q}'
        x=tab[k]
        b=tab[f'{src}/whole/base/{q}']
        ref=prior['by'][f'{src}/none/base/{q}']
        require(x['n']==ref['n'],k)
        if src=='r06':
            require(numbers(b,'n h e')==numbers(ref,'n h e'),k)
        if q in '01':
            begin=tab[f'{src}/begin/{r}/{q}']
            sessions=prior['info'][src+'/sessions']
            n=sessions if q=='0' else sessions*5//6
            change=src=='r04' and q=='1'
            errors=n if change and r=='base' else 0
            require(numbers(begin,FIELDS)==(n,n-errors,errors,0,0,n if change and r!='base' else 0),k)
            require(all(begin[f]<=x[f] for f in x),k)
        if r in ('forced','enrolled','safe'):
            gain=begin['diff'] if q in '01' else 0
            require(numbers(x,'h e diff lost added')==(b['h']+gain,b['e']-gain,gain,0,0),k)
        if src=='r06':
            continue
        # All six sampled phase entries, in both transfer directions.
        p=tab[f'{src}/pieces/{r}/{q}']
        rule='direct' if r=='simple' else 'base'
        prev=old['phase'][f'{src}/entry/{rule}/{q}']
        n,h,e=numbers(prev,'n h e')
        boost=144 if src=='r04' and q=='1' and r in ('forced','enrolled','safe') else 0
        require(n==144 and numbers(p,'n h e')==(n,h+boost,e-boost),(src,r,q))
        if r!='simple':
            require(numbers(p,'added lost diff')==(0,0,boost),(src,r,q))


def matched(tab):
    # Each role has identical observations for C, D and X. A singleton
    # correct for one role excludes the other, even with known enrollment.
    n=3*96
    require(n//20==14 and (4*n+4)//5==231 and n//20<(4*n+4)//5,'role bound')
    for s,r in product(SOURCES,RULES):
        pair=[tab[f'{s}/matched/{r}/{q}'] for q in '01']
        winner=int(s!='r04' or r!='base')
        for q,x in enumerate(pair):
            h=n if q==winner else 0
            different=n if s=='r04' and r!='base' else 0
            loss=different if q==0 else 0
            require(numbers(x,FIELDS)==(n,h,n-h,loss,loss,different),(s,r,q))
        require(pair[0]['h']==pair[1]['e'] and pair[1]['h']==pair[0]['e'],s)
        require(not all(5*x['h']>=4*n and 20*x['e']<=n for x in pair),(s,r))


def clipped(tab):
    for i,s in enumerate(SOURCES):
        for q in Q:
            k=f'{s}/lost/base/{q}'
            b=tab[k]
            whole=tab[f'{s}/whole/base/{q}']
            n=([7926,20910,80672] if q=='0' else [800,6388,18328] if q=='1'
               else [whole['n']]*3)[i]
            h=([7926,14998,57550] if q=='0' else [0,6388,18328] if q=='1' else [0]*3)[i]
            require(n<=whole['n'] and numbers(b,FIELDS)==(n,h,n-h,0,0,0),k)
            require(b==tab[f'{s}/false_start/base/{q}']==tab[f'{s}/lost/enrolled/{q}'],k)
            u=tab[f'{s}/lost/safe/{q}']
            unique=[672,2000,7693][i] if q=='0' else 0
            require(numbers(u,FIELDS)==(n,unique,0,0,h-unique,n-unique),k)
            forced=tab[f'{s}/lost/forced/{q}']
            require(forced==tab[f'{s}/lost/simple/{q}'],k)
            for r in RULES[1:]:
                require(forced==tab[f'{s}/false_start/{r}/{q}'],(k,r))
            # q3 changes masks in R04 while retaining all exclusions.
            loss=2318 if i==0 and q=='0' else 0
            gain=800 if i==0 and q=='1' else 0
            diff=loss+gain+(453 if i==0 and q=='3' else 0)
            require(numbers(forced,FIELDS)==(n,h-loss+gain,n-h+loss-gain,loss,loss,diff),k)


def validate(d,old,prior):
    require(set(d)=={'seal','training','rows'} and d['seal']['rules']==RULES,'design')
    blocks=len(SOURCES)*(1+3)+old['seal']['blocks']+prior['seal']['blocks']*2*4
    require(d['seal']['blocks']==blocks==3180,'record count')
    training(d['training'])
    tab=d['rows']
    keys={f'{s}/{t}/{r}/{q}' for s,t,r in product(SOURCES,TAGS,RULES)
          if (s,t)!=('r06','pieces') for q in TAGS[t]}
    require(set(tab)==keys,'cells')
    for k,x in tab.items():
        s,t,r,q=k.split('/')
        changes(x,tab[f'{s}/{t}/base/{q}'],k)
    starts(tab,old,prior)
    matched(tab)
    clipped(tab)
    expected={'pieces':(1728,1532,1676,1676,1676,653),
              'whole':(231656,230191,230221,230221,230221,204726),
              'begin':(594,564,594,594,594,594),
              'matched':(1728,864,864,864,864,864),
              'lost':(167547,105190,103672,105190,10365,103672),
              'false_start':(167547,105190,103672,103672,103672,103672)}
    for tag,(n,*hits) in expected.items():
        for r,h in zip(RULES,hits,strict=True):
            x=total(v for k,v in tab.items() if f'/{tag}/{r}/' in k)
            e=0 if (tag,r)==('lost','safe') else n-h
            require(numbers(x,'n h e')==(n,h,e),(tag,r))


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    extras=('capture473b.py','capture473.py','capture471.py','capture470.py','capture467.py',
            'capture462b.py','results473b.json','results473.json','@phase_pending467b.py',
            '@phase_source467c.py','@phase_handoff469.py','@phase_scope467.py')
    d=source('473c',REV,'initial',extra=extras)
    old=reference('473b','1111c22e3be9c23f00364dd5aacf6dd354b7b69270d17cee6c296354a86e8dc8')
    prior=reference('473','bc5b89d7ef80938137169e9aa6f828d4f7d1f05ac3bc8b9b407fa4c553ea5f52')
    validate(d,old,prior)
    edits=[('r04/pieces/base/1','e'),('r05/pieces/base/3','h'),('r04/pieces/simple/2','n'),
           ('r05/pieces/enrolled/5','diff'),('r04/whole/enrolled/1','h'),('r06/whole/base/4','n'),
           ('r05/begin/forced/0','n'),('r04/matched/enrolled/0','added'),
           ('r05/matched/base/1','e'),('r06/lost/safe/0','lost'),('r04/lost/forced/3','diff'),
           ('r05/lost/enrolled/1','diff'),('r04/false_start/safe/0','lost'),
           ('r06/false_start/enrolled/5','e'),('training','C')]
    for key,field in edits:
        a=deepcopy(d)
        if key=='training':
            a[key]['r04'][field]['1']+=1
        else:
            a['rows'][key][field]+=1
        try:
            validate(a,old,prior)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',key,field))
    require(digest(d)=='ef2038919f1d851fb5c8dfa2a3a32179c3afc7aee74dba8bc1e059665cd1ffe8','473c totals')
    print('473c verified. All 12 base and 12 direct fragment cells match 473b.',len(edits),'edits rejected.')
    print('First service hits 564 -> 594 of 594. Matched enrolled q0 0/864, q1 864/864.')
    print('Clipped safe 10365/167547 hits, 0 exclusions. False start adds 2318 q0 errors, fixes 800 q1.')
    print('Overlapping observations, no proof of genuine start, independent transfer or timeliness.')


if __name__ == '__main__':
    main()
