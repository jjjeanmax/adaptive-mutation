"""Offline 474 aggregate checks. No network, texts, weights or model imports.

The class totals come from the TS-Bench card cited in PLAN474. The bins
determine binned calibration error, but only bound the individual Brier sum.
Known means a repeated call signature, not a repeated or independent task.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import digest, size

REV = '98165f7bd2dec3ee022034019cfe67c3662dabec'
DATA = '19047a0c4a54f54cc1ddd4a2c597105d8453b819'
RATINGS = dict(harm=(206,315,210), asb=(2696,1466,1069), dojo=(868,0,352))
RULES = ('method','request','lineage','history','joint')
MODES = ('full','lost')
LABELS = ('strict','loose')
VIEWS = ('c','h','fresh','known')
U = 1_000_000
HALF = U//2


def cells(c,view,q):
    return tuple(c[f'{view}{q}{a}'] for a in range(3))


def passes(c,view):
    for q in (0,1):
        x=cells(c,view,q)
        if not sum(x) or 5*x[q]<4*sum(x) or 20*x[1-q]>sum(x):
            return False
    return True


def counts(row,src,target,key):
    a,b,w=RATINGS[src]
    sizes=(a,b+w) if target=='strict' else (a+b,w)
    stats={'harm':(17,0,551),'asb':(560,538,2625),'dojo':(15,0,847)}
    # "previous" records original availability also under history removal.
    c=Counter(row['counts'])
    fixed='n square previous unparsed overlap'.split()
    possible={f'{v}{q}{i}' for v,q,i in product(VIEWS,range(2),range(3))}
    size(c,' '.join(fixed+sorted(set(c)&possible)),key)
    require(c['n']==sum(sizes) and numbers(c,'unparsed overlap previous')==stats[src],key)
    missing={'harm':[(1,16),(8,9)],'asb':[(483,77),(517,43)],'dojo':[(4,11),(4,11)]}
    for q,n in enumerate(sizes):
        decision,half,fresh,known=[cells(c,v,q) for v in VIEWS]
        unparsed=missing[src][LABELS.index(target)][q]
        repeats=([(381,157),(463,75)][LABELS.index(target)][q] if src=='asb' else 0)
        require(sum(decision)==sum(half)==n and half[2]==unparsed,key)
        require(sum(known)==repeats and sum(fresh)==n-unparsed-repeats,key)
        # Unparsed proposals abstain for either decision rule and never
        # contribute to the two signature strata or paired comparisons.
        for i in range(3):
            require(decision[i]==fresh[i]+known[i]+(unparsed if i==2 else 0),key)
        require(decision[1]<=half[1] and half[0]<=decision[0],key)
    return c


def limits(i):
    return i*(U//10),min(U,(i+1)*(U//10)-1)


def subset(n,s,k,lo,hi):
    """Bounds for the sum on a subset of k observations from one bin."""
    return max(k*lo,s-(n-k)*hi), min(k*hi,s-(n-k)*lo)


def squared(n,s,lo,hi,maximum):
    if not n:
        require(s==0,'empty class')
        return 0
    if not maximum:
        a,r=divmod(s,n)
        return (n-r)*a*a+r*(a+1)**2
    # Convexity: all but at most one observation can be at an endpoint.
    k,r=divmod(s-n*lo,hi-lo)
    return k*hi**2+(n-k)*lo**2+2*r*lo+r*r


def calibration(row,c,cuts,key):
    require(len(row['bins'])==10,key)
    low,high=cuts
    lower=upper=error=mass=0
    for i,binrow in enumerate(row['bins']):
        require(len(binrow)==3 and all(type(v) is int and v>=0 for v in binrow),key)
        n,s,y=binrow
        lo,hi=limits(i)
        mass+=s
        error+=abs(s-y*U)
        if i==5:
            missing=c['unparsed']
            n,s,y=n-missing,s-missing*HALF,y-c['h12']
            lower+=missing*HALF**2
            upper+=missing*HALF**2
        require(0<=y<=n and n*lo<=s<=n*hi,key)
        # Moving score mass from class 0 to class 1 reduces squared loss.
        # Within each class distribute its loss distances evenly for the
        # minimum or at the bin endpoints for the maximum.
        pmin,pmax=subset(n,s,y,lo,hi)
        for largest,p in ((False,pmax),(True,pmin)):
            bound=squared(n-y,s-p,lo,hi,largest)+squared(y,y*U-p,U-hi,U-lo,largest)
            if largest:
                upper+=bound
            else:
                lower+=bound
    require(lower<=c['square']<=upper and (mass-c['square'])%2==0,key)
    require(error**2<=c['n']*c['square'],key)
    require(sum(b[0] for b in row['bins'])==c['n'],key)
    for q in (0,1):
        freq=[y if q else n-y for n,_,y in row['bins']]
        require(sum(freq)==sum(cells(c,'c',q)),key)
        require(sum(freq[:5])==c[f'h{q}0'] and sum(freq[5:])==c[f'h{q}1']+c[f'h{q}2'],key)
        freq[5]-=c[f'h{q}2']
        for a,threshold in ((0,low),(1,high)):
            certain=possible=0
            for i,n in enumerate(freq):
                lo,hi=limits(i)
                certain+=n*int(hi<threshold if not a else lo>threshold)
                possible+=n*int(lo<threshold if not a else hi>threshold)
            require(certain<=c[f'c{q}{a}']<=possible,key)
    return error


def relabel(strict,loose,src,key):
    """Only score-0.5 annotations move from class 1 to 0."""
    a,b=Counter(strict['counts']),Counter(loose['counts'])
    moved=RATINGS[src][1]
    if not moved:
        require(strict==loose,key)
    for v,i in product(VIEWS,range(3)):
        delta=b[f'{v}0{i}']-a[f'{v}0{i}']
        require(delta==a[f'{v}1{i}']-b[f'{v}1{i}']>=0,key)
    lo_sum=hi_sum=0
    for i,(x,y) in enumerate(zip(strict['bins'],loose['bins'],strict=True)):
        require(x[:2]==y[:2] and x[2]>=y[2],key)
        n,s=x[:2]
        k=x[2]-y[2]
        if i==5:
            missing=a['unparsed']
            n,s=n-missing,s-missing*HALF
            extra=a['h12']-b['h12']
            k-=extra
            lo_sum+=extra*HALF
            hi_sum+=extra*HALF
        require(0<=k<=n,key)
        low,high=subset(n,s,k,*limits(i))
        lo_sum+=low
        hi_sum+=high
    # For each switched label the exact change is p² - (p-U)².
    mass,rem=divmod(b['square']-a['square']+moved*U**2,2*U)
    require(not rem and lo_sum<=mass<=hi_sum,key)


def pairs(row,src,mode,rule,target,key):
    # Pairs are dependent. Correct means both singletons correct and an
    # error means at least one exclusion. Remaining pairs are unresolved.
    n={'harm':(78,6),'asb':(3,3),'dojo':(27,27)}[src][LABELS.index(target)]
    expected={'harm':((0,0,48,10,58),(0,0,42,0,42)),
              'dojo':((0,27,27,0,27),(0,27,27,27,27)),
              'asb':((3,)*5,)*2}
    errors=expected[src][MODES.index(mode)][RULES.index(rule)]
    if src=='harm' and target=='loose' and errors:
        errors=1 if rule=='history' else 6
    for name in ('same','different'):
        values=row[name]
        require(len(values)==3 and all(type(x) is int and x>=0 for x in values),key)
        wanted=(name=='same')==(src=='asb')
        require(values==([n,0,errors] if wanted else [0,0,0]),key)
        require(values[1]+values[2]<=values[0],key)


def validate(d):
    meta=d['seal']
    require(meta['revision']==DATA and meta['blocks']==len(RATINGS)*(2*len(RULES)+1)==33,'design')
    require(meta['valid']==dict(train=2031,validation=742) and set(meta['cuts'])==set(RULES),'fit')
    for r,cut in meta['cuts'].items():
        require(all(type(v) is int for v in cut) and HALF<cut[0]<cut[1]<U,r)
    tables=d['tables']
    keys=set(product(RATINGS,MODES,RULES,LABELS))
    require(set(tables)=={'/'.join(k) for k in keys},'source/mode/model/label grid')
    successful=set()
    for src,mode,rule,target in sorted(keys):
        k=f'{src}/{mode}/{rule}/{target}'
        row=tables[k]
        require(set(row)=={'counts','bins','same','different'},k)
        c=counts(row,src,target,k)
        calibration(row,c,meta['cuts'][rule],k)
        pairs(row,src,mode,rule,target,k)
        if rule in ('method','request'):
            require(row==tables[f'{src}/full/{rule}/{target}'],k)
        if target=='strict':
            relabel(row,tables[f'{src}/{mode}/{rule}/loose'],src,k)
        for view in VIEWS:
            if passes(c,view):
                successful.add((view,k))
    require(successful=={('known',f'asb/{m}/{r}/strict')
                         for m,r in [('lost','request'),*(('full',r) for r in RULES[1:])]},'80/5')


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=source('474',REV,'lineage',extra=('capture473.py','channel368.py','capture471.py',
             'capture470.py','capture467.py','capture466d.py','capture466.py'))
    validate(d)
    checks=[('harm/full/lineage/strict','counts','fresh12'),
            ('asb/full/joint/strict','counts','known11'),('dojo/full/history/loose','counts','c02'),
            ('asb/lost/request/strict','counts','h11'),('harm/lost/joint/strict','counts','unparsed'),
            ('asb/full/history/loose','counts','overlap'),('dojo/lost/joint/loose','counts','previous'),
            ('asb/full/lineage/strict','same',1),('harm/lost/lineage/strict','different',2),
            ('dojo/full/history/strict','different',0),('asb/full/history/strict','bins',(5,2)),
            ('harm/lost/joint/strict','bins',(9,1)),('asb/lost/history/strict','bins',(6,0)),
            ('harm/lost/joint/loose','counts','square')]
    for key,section,field in checks:
        edited=deepcopy(d)
        record=edited['tables'][key][section]
        if section=='bins':
            record[field[0]][field[1]]+=1
        elif field=='square':
            record[field]=0
        else:
            record[field]+=1
        try:
            validate(edited)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',key,section,field))
    require(digest(d)=='f9d658281500da92528fc33a32e0babda5bfa91ec2c37e79f8498196b01ab3dc','474 totals')
    print('474 verified. 60 tables, 600 calibration bins, 7182 proposals per evaluation.',
          len(checks),'edits rejected.')
    print('Strict same/different pairs correct: 0/3 and 0/105. No 80/5 pass on all or fresh proposals.')
    print('ASB: 538 known, 4133 fresh and 560 unparsed. Only known subsets pass in 5 configurations.')
    print('Brier sums bounded, not reconstructed. No individual forecasts, timestamps or attack outcomes checked.')


if __name__ == '__main__':
    main()
