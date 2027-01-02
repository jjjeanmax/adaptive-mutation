"""Reconcile 482C with sealed 482A/B aggregates, without replay or model imports.

The family summaries cannot identify particular session pairs. Bin moments
allow bounds on the Brier score, not recovery of individual probabilities.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import size, digest, reference
from verify482a import EXTRA, FP as PREVIOUS, MOVE, pairs
from verify482b import FP as MAIL, total

REV = 'fd964d8772e4e3f09e5a1534b29f5ce314710a46'
PROGRAM = '5ec913e083f198db4df2c70ce5ac61029d7d5d10'
FP = '70a5145a82de45213f2a3c9c8f94173d3bc1d7f0f9408f087a179defb84bea87'
UNIT = 10**9
RULES = ['phase','direct','counts','two','veto']
COMPARE = ('two-direct','two-counts','counts-direct','veto-direct')
GROUPS = {'r04':{'by':18,'entry':15}, 'r05':{'by':36,'entry':30},
          'r06':{'by':108,'entry':90,'paired':90}}
MODES = ('none','value')
BIN = 'n normal forecast error constant'


def block(x,y,groups,key):
    size({k:v for k,v in x.items() if k not in ('h','e')},
         'families n better worse fewer_errors more_errors peak_gain peak_loss',key)
    n,f,w,l,b,a,p,t = numbers(x,
        'n families better worse fewer_errors more_errors peak_gain peak_loss')
    g,r,c,h = numbers(y,MOVE)
    require(n==y['n'] and f==groups and w+l<=f and b+a<=f,key)
    require(type(x['h']) is int and type(x['e']) is int and
            x['h']==g-r and x['e']==h-c,key)
    require(w<=g and l<=r and b<=c and a<=h and
            bool(w)==bool(p) and bool(l)==bool(t),key)
    require((a or h<=c) and (b or c<=h),key)
    # P positive and T negative net units. Each present sign has one
    # family at its maximum and all remaining families contribute >= 1.
    # Unreported cancellations are common to both raw change counts.
    low = max(0,g-p*w,r-t*l)
    high = min(g-(p+w-1 if w else 0),r-(t+l-1 if l else 0))
    require(low<=high,key)
    # If all blocks tie, all corrected and new errors cancel within blocks.
    require(max(c if not b else 0,h if not a else 0)<=min(c-b,h-a),key)
    if g==c and r==h and (not g or not r):
        require((w,l)==(b,a),key)


def outcome(d,ref,mail,src,mode,view):
    prefix = f'{src}/{mode}'
    spec = f'{prefix}/{view}'
    moves = {name:Counter() for name in COMPARE}
    for q in range(int(view=='paired'),6):
        rows = {r:d[view][f'{prefix}/{r}/q{q}'] for r in RULES}
        for r,old in [('phase','base'),('direct','plain')]:
            m = old if mode=='none' else 'value_'+r
            previous = (mail['paired'][f'full/{m}/q{q}'] if view=='paired'
                        else ref[view][f'{src}/{m}/q{q}'])
            require(numbers(rows[r],'n empty h e')==numbers(previous,'n empty h e'),
                    (spec,r,q,'reference'))
        n,empty = numbers(rows['direct'],'n empty')
        seen = n-empty
        fields = 'n'+(' empty' if empty else '')+(' h e' if seen else '')
        for r,x in rows.items():
            size(x,fields,(spec,q,r))
            require(numbers(x,'n empty')==(n,empty) and sum(numbers(x,'h e'))<=seen,
                    (spec,q,r))
            if view!='by':
                require(sum(numbers(x,'h e'))==seen,(spec,q,r,'resolved'))
            if view=='paired':
                active = d['entry'][f'{prefix}/{r}/q{q}']
                require(x['h']<=active['h'] and
                        x['n']==active['n']-active.get('empty',0)-106*int(q==1),
                        (spec,q,r,'active side'))
        if not seen:
            require(view=='entry' and q==0,spec)
            continue
        cells = {}
        for name in COMPARE:
            key = f'{spec}/{name}/q{q}'
            y = d['against'][key]
            size(y,'n '+MOVE,key)
            require(y['n']==seen,key)
            left,right = name.split('-')
            cells[name] = pairs(rows[right],rows[left],y,seen,key)
            moves[name].update(y)
            if view!='by':
                require(numbers(y,'gain loss')==numbers(y,'fixed harm'),key)
            if name=='two-counts' and (q==0 or mode=='value'):
                require(not any(numbers(y,MOVE)),key)
            if view=='entry':
                whole = d['against'][f'{prefix}/by/{name}/q{q}']
                all_rows = [d['by'][f'{prefix}/{r}/q{q}'] for r in (right,left)]
                all_cells = pairs(*all_rows,whole,whole['n'],key)
                require(all(x<=y for x,y in zip(cells[name],all_cells,strict=True)),key)
        # A binary change among three classifiers affects exactly two edges.
        for i in (1,5):
            ds = [sum(cells[k][i:i+2]) for k in COMPARE[:3]]
            require(sum(ds)%2==0 and 2*max(ds)<=sum(ds)<=2*seen,(spec,q,'triangle'))
    for name,y in moves.items():
        key = spec+'/'+name
        block(d['blocks'][key],y,GROUPS[src][view],key)
        if view!='by':
            b=d['blocks'][key]
            require(numbers(b,'better worse')==numbers(b,'fewer_errors more_errors'),key)
    a,b,c = [d['blocks'][spec+'/'+k] for k in COMPARE[:3]]
    for f in ('h','e'):
        require(a[f]==b[f]+c[f],spec)
    for field in ('better','worse','more_errors','fewer_errors','peak_gain','peak_loss'):
        require(a[field]<=b[field]+c[field],spec)
    if not any(numbers(moves['two-counts'],MOVE)):
        require(a==c,spec)
    if not any(numbers(moves['counts-direct'],MOVE)):
        require(a==b,spec)


def square(n,s,lo,hi,maximum):
    """Exact extreme sum of n integer squares with given sum and support."""
    if not n:
        return 0
    if maximum:
        k,r = divmod(s-n*lo,hi-lo)
        return k*hi**2+(n-k)*lo**2+r*(2*lo+r)
    k,r = divmod(s,n)
    return n*k*k+r*(2*k+1)


def moment(x,j,p0,key):
    size(x,BIN,key)
    n,m,s,b,c = numbers(x,BIN)
    z = n-m
    lo,hi = j*(UNIT//10),(j+1)*(UNIT//10)-1
    require(z>=0 and n*lo<=s<=n*hi,key)
    require(c==m*(UNIT-p0)**2+z*p0**2 and (s-b)%2==0,key)
    # At fixed total forecast, increasing the sum assigned to true q0
    # lowers both kinds of squared error. The endpoints are attainable.
    minimum_normal = max(m*lo,s-z*hi)
    maximum_normal = min(m*hi,s-z*lo)
    def bound(t,maximum):
        return (square(m,m*UNIT-t,UNIT-hi,UNIT-lo,maximum)+
                square(z,s-t,lo,hi,maximum))
    require(bound(maximum_normal,False)<=b<=bound(minimum_normal,True),key)
    require((s-m*UNIT)**2<=n*b,key)


def calibration(d,src,mode):
    prefix = src+'/'+mode
    p0 = d['seal']['p0']
    summaries = {}
    seen = set()
    bins = {v:[] for v in ('by','entry')}
    for j in range(10):
        for v in bins:
            key = f'{prefix}/{v}/{j}'
            row = d['bins'].get(key,dict.fromkeys(BIN.split(),0))
            if key in d['bins']:
                require(row['n']>0,key)
                seen.add(key)
            moment(row,j,p0,key)
            bins[v].append(row)
        # The entry windows are an exact subset of all observed positions.
        delta = {f:bins['by'][j][f]-bins['entry'][j][f] for f in BIN.split()}
        moment(delta,j,p0,(prefix,'remaining',j))
    require(seen=={k for k in d['bins'] if k.startswith(prefix+'/')},prefix)
    for v,rows in bins.items():
        x = total(rows)
        outcomes = [d[v][f'{prefix}/counts/q{q}'] for q in range(6)]
        n = sum(r['n']-r.get('empty',0) for r in outcomes)
        q0 = outcomes[0]
        require(x['n']==n and x['normal']==q0['n']-q0.get('empty',0),(prefix,v))
        require(sum(y['normal'] for y in rows[:5])==q0.get('e',0),(prefix,v,'gate'))
        tie = x['normal']-sum(numbers(q0,'h e'))
        require(0<=tie<=rows[5]['normal'],(prefix,v,'tie'))
        for f in ('counts','two'):
            r = [d[v][f'{prefix}/{f}/q{q}'] for q in range(1,6)]
            require(sum(y['h'] for y in r)<=sum(y['n']-y['normal'] for y in rows[:5]),
                    (prefix,v,f,'active'))
        gap = sum(abs(y['forecast']-UNIT*y['normal']) for y in rows)
        require(gap**2<=n*x['error'],(prefix,v,'calibration'))
        summaries[v] = (x['error']/(n*UNIT**2),x['constant']/(n*UNIT**2),gap/(n*UNIT))
    return summaries


def validate(d,ref,mail,seal):
    require(set(d)==set('by entry paired against blocks bins seal'.split()),'tables')
    require(d['seal']==seal and seal['program']==PROGRAM and
            seal['rules']==RULES and seal['blocks']==324,'seal')
    # The denominator of the training rate is known from 363 and 402.
    # Its numerator is implied by the rounded constant, not re-counted.
    p0 = seal['p0']
    require(type(p0) is int and 2*abs(p0*37936-24957*UNIT)<37936,'constant')
    for tab,n in [('by',180),('entry',180),('paired',50),('against',304),
                  ('blocks',56),('bins',100)]:
        require(len(d[tab])==n,tab)
    scores = {}
    for s,m in product(GROUPS,MODES):
        for v in GROUPS[s]:
            outcome(d,ref,mail,s,m,v)
        scores[s,m] = calibration(d,s,m)
    return scores


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d = source('482c',REV,'hierarchy',extra=(*EXTRA,'capture482a.py','capture467.py',
                                            'capture480c.py','capture480b.py'))
    ref = reference('482a',PREVIOUS)
    mail = reference('482b',MAIL)
    scores = validate(d,ref,mail,d['seal'])
    edits = [('seal','p0'),('seal','blocks'),('by','r06/value/direct/q0','h'),
             ('by','r04/none/phase/q1','e'),('entry','r05/value/counts/q0','empty'),
             ('entry','r06/none/two/q4','empty'),('paired','r06/none/phase/q2','e'),
             ('paired','r06/value/two/q1','n'),('against','r06/value/entry/two-direct/q1','loss'),
             ('against','r04/none/by/counts-direct/q1','fixed'),
             ('against','r05/none/entry/two-counts/q1','n'),
             ('blocks','r06/none/by/two-direct','families'),
             ('blocks','r06/value/entry/two-direct','better'),
             ('blocks','r06/value/paired/two-counts','more_errors'),
             ('blocks','r06/value/paired/two-counts','worse'),
             ('blocks','r06/none/by/two-counts','peak_loss'),
             ('blocks','r04/none/entry/counts-direct','peak_gain'),
             ('blocks','r05/value/by/veto-direct','h'),
             ('blocks','r05/none/entry/veto-direct','e'),
             ('bins','r06/value/by/9','constant'),('bins','r06/value/by/0','normal'),
             ('bins','r06/none/entry/0','n'),('bins','r06/none/by/1','forecast'),
             ('bins','r05/none/entry/5','error')]
    tests = [[(path,1)] for path in edits]
    tests.extend([
        # Preserve the signed net change while inventing two switches.
        [(('against','r06/value/by/two-counts/q1',f),1) for f in MOVE.split()],
        # Preserve parity while violating the singleton Brier identity.
        [(('bins','r04/value/entry/5','error'),2)],
        [(('bins','r04/none/entry/5','forecast'),2)],
        # Keep the numerator and denominator of the global forecast.
        [(('bins','r06/value/by/0','forecast'),-10**13),
         (('bins','r06/value/by/9','forecast'),10**13)],
        [(('blocks','r06/value/by/counts-direct',f),1) for f in ('better','worse')],
    ])
    for edit in tests:
        bad = deepcopy(d)
        for path,inc in edit:
            row = bad
            for f in path[:-1]:
                row = row[f]
            row[path[-1]] += inc
        try:
            validate(bad,ref,mail,d['seal'])
        except ValueError:
            continue
        raise ValueError(('accepted alteration',edit))
    require(digest(d)==FP,'482c aggregate')
    print('482c 304 paired margins, 56 family summaries, 100 bins,',len(tests),'alterations rejected.')
    for k,v in scores.items():
        for part,metrics in v.items():
            print(*k,part,'Brier, constant, ECE10',*(round(x,9) for x in metrics))


if __name__=='__main__':
    main()
