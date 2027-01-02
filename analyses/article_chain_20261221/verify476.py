"""Offline check of the conflict correction on the same recordings as 475.

The 'other' count evaluates the FIRST neighbouring receipt after a hypothetical
marker. It cannot certify any phase or a timely action on the stopped line.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify462 import source, require, numbers
from verify470 import size, digest, reference
from verify475 import ARCHIVES, N, check_cell, clocks

REV = '277a766f28a63997ec215a3f74154002439eb978'
MODES = ('full','hidden','none')
RULES = ('recover','carry','output','union','previous_op','restart','direct','short')
LAGS = (0,50,200,250)
PAIRS = [m+'/'+r for m,r in product(MODES,RULES)]


def stress(rows):
    require(set(rows) == set(RULES), 'stress cells')
    # Counts of q0 singleton, q1 singleton and identical to recover.
    expected = [(20,44,64),(48,16,34),(48,16,34),(19,15,34),
                (20,44,40),(0,64,44),(44,20,36),(52,12,30)]
    for r,goal in zip(RULES,expected,strict=True):
        x = rows[r]
        size(x,'n h0 h1 e0 e1 same',r)
        n,a,b,c,d,s = numbers(x,'n h0 h1 e0 e1 same')
        require(n == 4**3 and (a,b,s) == goal and c == b and d == a, r)
        if r == 'union':
            require(a+b == s and a <= 20 and b <= 44, r)
        else:
            # With only two singleton outputs, same = agreements on 0 and 1.
            twice = s + a - 44
            require(a+b == n and twice%2 == 0 and
                    max(0,a-44) <= twice//2 <= min(a,20), r)


def neighbour(doc, clock):
    tab = doc['other']
    keys = {f'{s}/{p}/{lag}' for s,p,lag in product(ARCHIVES,PAIRS,LAGS)}
    require(set(tab) == keys,'neighbour cells')
    for s,target in zip(ARCHIVES, (
        [(0,0)]*4, [(112,112),(112,101),(112,39),(0,0)],
        [(678,677),(676,652),(672,267),(0,0)]), strict=True):
        n, empty = clock[s,0]
        require(n == empty, s)
        for p,lag in product(PAIRS,LAGS):
            k = f'{s}/{p}/{lag}'
            x = tab[k]
            size(x,'n marked visible next h e',k)
            require(numbers(x,'n marked visible next') ==
                    (n,target[0][0],*target[LAGS.index(lag)]), k)
            # Each selected neighbour is a distinct routine receipt. The
            # merged q0 table includes all of them plus other q0 receipts.
            q0 = doc['returns'][f'{s}/{p}/q0']
            require(x['h'] + x['e'] <= x['next'] and x['h'] <= q0['h'] and
                    x['e'] <= q0['e'] and x['next']-x['h']-x['e'] <=
                    q0['n']-q0['h']-q0['e'], k)
    for m,hits in zip(MODES, [(777,748,305,0),(776,748,305,0),(770,743,304,0)], strict=True):
        for lag,h in zip(LAGS,hits,strict=True):
            total = Counter()
            for s in ARCHIVES:
                total.update(tab[f'{s}/{m}/carry/{lag}'])
            require(numbers(total,'n marked h e') == (809,790,h,0), (m,lag))


def delta(doc, p, q):
    mode, rule = p.split('/')
    key = f'{p}/q{q}'
    f = doc['delta'].get(key)
    if f is not None:
        size(f,'n gain lost fixed harm',key)
        require(f['n'] > 0 and rule != 'recover', key)
    n,g,l,x,y = numbers(f or {},'n gain lost fixed harm')
    new = doc['returns']['all/'+key]
    old = doc['returns'][f'all/{mode}/recover/q{q}']
    require(g+l <= n <= old['n'] and x+y <= n and
            new['h'] == old['h'] + g-l and new['e'] == old['e'] + y-x, key)
    require(l <= old['h'] and x <= old['e'] and
            n <= old['n'] - old['h'] + l, key)
    if rule == 'union':
        require(g == y == 0, key)
    # Marginal changes on each archive must fit inside the paired totals.
    counts = Counter()
    win = Counter()
    for s in ARCHIVES:
        a = f'{s}/{mode}/recover/q{q}'
        b = s+'/'+key
        t,u = doc['returns'][a],doc['returns'][b]
        h,e = u['h']-t['h'], u['e']-t['e']
        counts.update(g=max(0,h),l=max(0,-h),x=max(0,-e),y=max(0,e))
        w,z = doc['windows'][a],doc['windows'][b]
        win.update({field:abs(z[field]-w[field]) for field in ('hit','clean','e','first')})
    require(all(counts[k] <= v for k,v in zip('glxy',(g,l,x,y),strict=True)) and
            max(win.values()) <= n, key)
    return n


def validate(doc, base, clock):
    require(set(doc) == {'seal','returns','windows','sessions','delta','stress','other'}
            and doc['seal']['rules'] == list(RULES) and doc['seal']['blocks'] == 276, 'design')
    keys = {f'{p}/q{q}' for p,q in product(PAIRS,range(6))}
    cells = {s+'/'+k for s,k in product((*ARCHIVES,'all'),keys)}
    require(set(doc['sessions']) == set(PAIRS) and set(doc['delta']) <= keys and
            set(doc['windows']) == set(doc['returns']) == cells, 'cells')
    stress(doc['stress'])
    for p in PAIRS:
        m,r = p.split('/')
        sess = doc['sessions'][p]
        size(sess,'n false',p)
        require(sess['n'] == 276 and sess['false'] <= min(276,
                doc['returns']['all/'+p+'/q0']['e']),p)
        if r in ('direct','recover'):
            require(sess == base['sessions'][p],p)
        for s,q in product((*ARCHIVES,'all'),range(6)):
            k = f'{s}/{p}/q{q}'
            t,w = doc['returns'][k], doc['windows'][k]
            check_cell(t,w,k)
            require(t['n'] == base['returns'][f'{s}/{m}/recover/q{q}']['n']
                    and numbers(w,'n empty') == clock[s,q], k)
            for section in ('windows','returns'):
                row = doc[section][k]
                if r in ('recover','direct'):
                    require(row == base[section][k], (k,'475'))
                if s == 'all':
                    parts = [doc[section][a+k[3:]] for a in ARCHIVES]
                    require(all(sum(u[f] for u in parts) == v for f,v in row.items()), k)
        changed = sum(delta(doc,p,q) for q in range(6))
        if r == 'direct':
            require(changed == base['links'][m]['direct'], p)
        if r == 'carry':
            returns, windows = Counter(), Counter()
            for q in range(6):
                k = 'all/'+p+f'/q{q}'
                t,w = doc['returns'][k], doc['windows'][k]
                returns.update(t)
                windows.update(w)
                require(w['clean'] == doc['windows'][k.replace('carry','restart')]['clean'],k)
                require((5*w['clean'] >= 4*w['n'] and 20*w['e'] <= w['n']) == (q!=0),k)
            i = MODES.index(m)
            require(numbers(returns,'n h e') == (N,(202047,201872,200052)[i],0)
                    and numbers(windows,'n clean empty e') == (3116,(2283,2282,2265)[i],817,0)
                    and changed == (28,28,29)[i],p)
            for s,gain in zip(ARCHIVES,(2,2,15),strict=True):
                k = f'{s}/{p}/q1'
                require(doc['windows'][k]['clean'] ==
                        base['windows'][k.replace('carry','recover')]['clean'] + gain,k)
    neighbour(doc,clock)


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    extra = ('capture475.py','results475.json','@phase_echo475.py','capture463d.py',
             '@phase_handoff469.py','@phase_scope467.py','@phase_pending467b.py',
             'capture440.py','side440.py','capture471.py','capture470.py','capture467.py',
             'capture459.py','capture463.py','edges471.json','edges471.py')
    doc = source('476', REV, 'transfer', extra=extra)
    base = reference('475','e475720353473fa50028b07357d0e728d0a8a8bd23852798d26528cbda89308d')
    clock = clocks()
    validate(doc,base,clock)
    edits = [('returns','r06/full/recover/q1','h',-1),
             ('windows','all/none/direct/q1','e',-1),
             ('windows','r04/hidden/carry/q0','empty',-1),
             ('windows','all/full/carry/q1','clean',-1),
             ('sessions','none/carry','false',1),
             ('delta','none/carry/q1','lost',-1),
             ('delta','hidden/carry/q0','fixed',-1),
             ('delta','full/direct/q0','n',1),
             ('other','r05/full/carry/50','next',-1),
             ('other','r06/none/carry/0','h',1),
             ('other','r06/full/direct/250','visible',1),
             ('stress','carry','same',1),('stress','union','e1',1)]
    for table,k,f,v in edits:
        bad = deepcopy(doc)
        bad[table][k][f] += v
        try:
            validate(bad,base,clock)
        except ValueError:
            continue
        raise ValueError(('accepted alteration', k, f))
    require(digest(doc) == '3b80a73b9fb1db7bd1a613f9070d97446fc72979495a02ef2f195492884c707f',
            '476 aggregate fingerprint')
    print('476 verified against 475 and 471.', len(edits), 'alterations rejected.')
    print('Carry clean windows 2283/2282/2265, q1 +19 in each mode, no exclusions.')
    print('q0 0/809. First neighbour only, full 777/748/305/0. Synthetic q1 E 48/64.')


if __name__ == '__main__':
    main()
