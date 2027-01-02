"""Audit 477c locally. No network, individual records, or trained scorer.

The fixed reference counts and commitment were independently reproduced in
memory from the checked VINST CSV. Saved sums cannot establish chronology or
reconstruct individual predictions, including those without a later outcome.
"""
from copy import deepcopy
from fractions import Fraction
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import size, digest

REV='1407d895d6a0e883ac5e3117ecea77799c1d1d70'
PIN='d037d41c6616bf4df12bd56e6c365c6264d65937c6cb723c595996beae5e52ef'
TOTAL='e81304b17d0fc875f10cfa7b76d17248989132b263f6b427b108452f9bc5f1bc'
UNIT=10**9
RULES=('stay','current','prior','context')
POSITIONS=('first','last')
SCOPES=('all','wait','direct')
INFO={'new':dict(cases=2925,paired=2696,pairs=5689),
      'overlap':dict(cases=3739,paired=659,pairs=1879)}
# Cases, followed by (n, current errors at last, context h/e at last,
# context Brier numerator at first and last) for no change and for change.
REF={
    ('new','all'):(2696,(3860,33,693,33,53073251420,84372540343),
                        (1829,54,1775,4,1425216460151,43348914922)),
    ('new','wait'):(391,(430,2,59,2,5912305210,16781361106),
                        (144,10,134,0,112209497136,6729026776)),
    ('overlap','all'):(659,(1086,18,578,18,14932008042,36142731489),
                           (793,21,772,4,617931466867,16850067518)),
    ('overlap','wait'):(351,(445,3,37,3,6118548415,20548188567),
                            (104,10,94,0,81040192376,6893501904)),
}
DIRECT={'new':2685,'overlap':542}
PRIOR=Fraction(310+1,1561+2)


def nano(x):
    return int(UNIT*x+Fraction(1,2))


def expected(part,pos,scope,rule,y):
    if scope=='direct':
        # The same case may contribute to both subsets. Only pairs add.
        full=expected(part,pos,'all',rule,y)
        wait=expected(part,pos,'wait',rule,y)
        return {f:v-wait[f] for f,v in full.items()}
    n,err,h,e,first,last=REF[part,scope][1+y]
    if pos=='first':
        err,h,e,last=n*y,0,0,first
    base=err
    if rule in ('prior','stay'):
        err=n*y
    if rule=='prior':
        h=e=0
        last=n*nano((PRIOR-y)**2)
    if rule in ('current','stay'):
        h,e,last=n-err,err,UNIT*err
    # In this replay context never corrects or spoils a current prediction.
    # This is checked against paired gain/lost counts, not inferred from ties.
    return dict(n=n,err=err,h=h,e=e,brier=last,
                gain=max(base-err,0),lost=max(err-base,0))


def case_counts(row,count,rule,pair,tag):
    require(row['n']==count and 0<count<=sum(r['n'] for r in pair),tag)
    require(all(type(v) is int and v>0 for v in row.values()),tag)
    names={'n'}
    for metric in ('error','brier'):
        fields=[metric+'_'+k for k in ('better','tie','worse')]
        names.update(fields)
        a,b,c=(row.get(k,0) for k in fields)
        require(a+b+c==count,tag)
        if metric=='error':
            require(a<=sum(r['gain'] for r in pair) and
                    c<=sum(r['lost'] for r in pair),tag)
            outcomes=(a,b,c)
        elif rule in ('current','stay'):
            require((a,b,c)==outcomes,tag)
    require(set(row)<=names,tag)


def calibration(bins,tag,pair,rule):
    rows={int(k[-1]):v for k,v in bins.items() if k.startswith(tag+'/')}
    require(sum(v['n'] for v in rows.values())==sum(r['n'] for r in pair),tag)
    require(sum(v['y'] for v in rows.values())==pair[1]['n'],tag)
    require(sum(v['brier'] for v in rows.values())==sum(r['brier'] for r in pair),tag)
    # No occupied bin crosses the forced classification threshold here.
    require(2 not in rows and sum(v['y'] for i,v in rows.items() if i<2)==pair[1]['err']
            and sum(v['n']-v['y'] for i,v in rows.items() if i>2)==pair[0]['err'],tag)
    for i,v in rows.items():
        size(v,'n y p brier',tag)
        n,y,p,b=numbers(v,'n y p brier')
        lo=i*(UNIT//5)
        hi=lo+UNIT//5
        require(n>0 and y<=n and lo*n<=p<=hi*n,tag)
        require((n-y)*lo**2+y*(UNIT-hi)**2 <= (b+n)*UNIT and
                (b-n)*UNIT <= (n-y)*hi**2+y*(UNIT-lo)**2,tag)
        if rule in ('stay','current'):
            require(i in (0,4) and p==(n*UNIT if i else 0)
                    and b==(n-y if i else y)*UNIT,tag)
        if rule=='prior':
            require(i==0 and p==n*nano(PRIOR),tag)


def validate(d):
    require(set(d)=={'by','cases','bins','seal','info'} and d['info']==INFO,'tables')
    seal=d['seal']
    require(seal['cut']=='2012-05-03' and seal['train']==1561 and
            seal['rules']==list(RULES) and seal['observations']==PIN and
            seal['blocks']==sum(r['cases'] for r in INFO.values())==7554-890,'split')
    tags={'/'.join(t) for t in product(INFO,POSITIONS,SCOPES,RULES)}
    require(set(d['cases'])==tags and set(d['by'])=={t+'/'+y for t in tags for y in '01'},'keys')
    keys={t+'/'+i for t in tags if '/all/' in t for i in '01234'}
    require(len(d['bins'])==22 and set(d['bins'])<=keys,'bins')
    for tag in sorted(tags):
        part,pos,scope,rule=tag.split('/')
        count=DIRECT[part] if scope=='direct' else REF[part,scope][0]
        pair=[d['by'][tag+'/'+y] for y in '01']
        for y,r in enumerate(pair):
            size(r,'n err h e brier gain lost',tag)
            require(r==expected(part,pos,scope,rule,y),tag)
            require(r['e']<=r['err']<=r['n']-r['h'],tag)
        case_counts(d['cases'][tag],count,rule,pair,tag)
        if scope=='all':
            require(sum(r['n'] for r in pair)==INFO[part]['pairs'] and
                    count==INFO[part]['paired'],tag)
            calibration(d['bins'],tag,pair,rule)
    for scope in ('all','wait'):
        tag=f'new/last/{scope}/'
        ctx,cur=([d['by'][tag+rule+'/'+y] for y in '01'] for rule in ('context','current'))
        require(sum(r['brier'] for r in ctx)>sum(r['brier'] for r in cur) and
                all(x['err']==y['err'] for x,y in zip(ctx,cur)),tag)
        require(any(5*r['h']<4*r['n'] or 20*r['e']>r['n'] for r in ctx),tag)
        require(all(5*r['h']>=4*r['n'] and 20*r['e']<=r['n'] for r in cur)==(scope=='all'),tag)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=source('477c',REV,'group',extra=('external477b.py','capture476.py','capture475.py','capture463d.py'))
    validate(d)
    edits=[('seal','train'),('info','new','paired'),('by','new/first/all/context/0','h'),
           ('by','new/last/wait/context/1','e'),('by','new/last/all/context/0','brier'),
           ('by','new/last/all/context/1','gain'),('by','overlap/first/direct/prior/1','n'),
           ('by','overlap/last/all/current/0','err'),('cases','new/last/all/context','error_tie'),
           ('bins','new/last/all/context/0','y'),('bins','new/last/all/prior/0','p')]
    for path in edits:
        bad=deepcopy(d)
        row=bad
        for key in path[:-1]:
            row=row[key]
        row[path[-1]]+=1
        try:
            validate(bad)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',path))
    require(digest(d)==TOTAL,'independent aggregate digest')
    print('477c: 5689 new + 1879 overlap pairs, 96 class rows, 48 case groups, 22 bins,',
          len(edits),'alterations rejected. Local aggregates only.')


if __name__=='__main__':
    main()
