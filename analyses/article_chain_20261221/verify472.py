"""Check 472 from published counts and sealed source, without archives or replay.

Logical equality below concerns aggregates only. The per-lookup equality
check and individual clocks cannot be regenerated from these tables.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import reference, digest, size

REV = '127a7cfdd9b19f45bbd053f50534b446197dc2d5'
MODES = 'stable change late stale unknown_codes identical copy'.split()
RULES = 'open control first union current inline suffix trigger'.split()
FIELDS = ('offered same issued250 correct error before strict prepared '
          'held received forwarded loss before_issue')
LOGIC = 'offered same correct error held received loss'
PAIR = 'n h e strict'
OUTCOME = 'routine stopped joint'
N = (2660, 1210, 727, 413, 217, 93)


def total(rows):
    return sum(map(Counter, rows), Counter())


def windows(doc, old):
    meta = doc['seal']
    require(meta['states'] == old['seal']['states'] == 1943 and
            meta['modes'] == MODES and meta['rules'] == RULES, 'design')
    expected = {}
    seen = Counter()
    for src, q in product(('r04', 'r05', 'r06'), range(1, 6)):
        r = old['entry'][f'{src}/full/base/{q}']
        expected[f'{src}/{q}'] = r['n']
        require(r['seen'] == r['first250'], (src,q))
        seen[q] += r['seen']
        if r['n'] != r['seen']:
            expected[f'{src}/missing/{q}'] = r['n'] - r['seen']
    require(doc['counts'] == expected and sum(seen.values()) == N[0] and
            tuple(seen[q] for q in range(1,6)) == N[1:], 'paired windows')
    require({k:v for k,v in expected.items() if '/missing/' in k} ==
            {'r06/missing/2':2, 'r06/missing/3':2, 'r06/missing/4':4}, 'missing')
    require(meta['blocks'] == sum(v for k,v in expected.items() if '/missing/' not in k)
            == 2668 and old['seal']['blocks'] == 324, 'enrolment')
    for mode, channel in [('stable','full'), ('unknown_codes','none')]:
        for q in range(1,6):
            x = total(old['entry'][f'{src}/{channel}/base/{q}'] for src in ('r04','r05','r06'))
            k = f'{mode}/current/{q}'
            require(numbers(doc['metrics'][k], 'offered correct error') ==
                    numbers(x, 'seen h250 e'), k)


def check_arm(mode, rule, m, pairs):
    name = mode+'/'+rule
    for q,r in enumerate(m):
        key = (name,q)
        size(r, FIELDS, key)
        n,s,d,h,e,b,t,p,w,a,f,l,g = numbers(r,FIELDS)
        require(n == N[q] and s == (n if mode == 'identical' else 0), key)
        require(h+e <= n and max(0,h+b-n) <= t <= min(h,b), key)
        require(b <= p <= n and b <= g <= d <= n, key)
        if rule in ('first','union'):
            require(p == b, key)
        require(w+a == n and l == (w if q == 0 else 0) and
                f == (a if mode == 'copy' else 0), key)
        if rule in ('open','control'):
            require(h == e == w == 0, key)  # mask 63, delivery unconditional
        if q in (1,2,3,4):
            require(w == 0, key)
            if rule in ('suffix','trigger'):
                require(h == e == 0, key)
        if q == 5:
            require(h == w, key)  # q5 firsts are R, held exactly for mask 32
    a = total(m[1:])
    for q,r in enumerate(pairs,1):
        key = (name,'pair',q)
        size(r, PAIR+' '+OUTCOME if q == 5 else PAIR, key)
        n,h,e,t = numbers(r,PAIR)
        require(n == N[q] and t <= h <= n-e and t <= m[q]['strict'] and
                h <= m[q]['correct'] and e >= m[q]['error'], key)
    together = total(pairs)
    if rule == 'union' or (mode == 'late' and rule != 'first'):
        # A common mask cannot be a singleton for each of two different roles.
        require(together['h'] == 0, name)
    for field, single in [('h','correct'),('strict','strict')]:
        require(a[single]+m[0][single]-N[0] <= together[field] <= min(a[single],m[0][single]),name)
    require(m[0]['error'] <= together['e'] <= a['error']+m[0]['error'], name)
    ok,stopped,joint = numbers(pairs[-1],OUTCOME)
    # Each q5 pair has one primary delivery opportunity per side. In copy
    # mode, any successful routine delivery also reaches the other consumer.
    require(ok == N[5]-m[0]['loss'] and joint <= pairs[-1]['h'], name)
    if mode == 'copy':
        require(joint == 0 and max(0,m[5]['held']-ok) <= stopped <=
                min(m[5]['held'],N[5]-ok), name)
    else:
        require(stopped == m[5]['held'] and joint == pairs[-1]['h'] and
                max(0,ok+stopped-N[5]) <= joint <= min(ok,stopped), name)
    if mode == 'identical':
        require(together['h'] == joint == 0 and m[0]['held'] == a['held'] and
                m[0]['received'] == a['received'] and ok+stopped == N[5], name)
        if rule in ('suffix','trigger'):
            require(m[0]['correct'] == m[5]['error'] and m[0]['error'] == m[5]['correct'],name)
        elif rule not in ('open','control'):
            require(together['e'] == N[0] and a['correct']+m[0]['correct'] <= N[0],name)


def validate(doc, old):
    windows(doc,old)
    for section,qs in [('metrics',range(6)), ('pairs',range(1,6))]:
        require(set(doc[section]) == {f'{mode}/{rule}/{q}' for mode,rule,q
                                      in product(MODES,RULES,qs)},section)
    logical, timing, outcome = {}, {}, {}
    for mode,rule in product(MODES,RULES):
        k = mode+'/'+rule
        m = [doc['metrics'][k+'/'+str(q)] for q in range(6)]
        p = [doc['pairs'][k+'/'+str(q)] for q in range(1,6)]
        check_arm(mode,rule,m,p)
        logical[k] = ([numbers(x,LOGIC) for x in m],[numbers(x,'n h e') for x in p])
        timing[k] = numbers(total(m),'prepared issued250 before strict before_issue') + (total(p)['strict'],)
        outcome[k] = numbers(p[-1],OUTCOME)
    def equal(left,right):
        require(logical[left] == logical[right],(left,right))
        if 'copy/' not in left+right:
            require(outcome[left] == outcome[right],(left,right))
    for mode in MODES:
        equal(mode+'/open', mode+'/control')
        equal(mode+'/current', mode+'/inline')
        if mode in ('stable','unknown_codes','identical','stale'):
            equal(mode+'/current', mode+'/first')
        if mode in ('late','identical'):
            equal(mode+'/current', mode+'/union')
    for rule in RULES:
        equal('copy/'+rule,'change/'+rule)
        require(outcome['copy/'+rule][1:] == (0,0),rule)
    for mode in ('change','late','stale'):
        equal(mode+'/first','change/first')
        equal(mode+'/union','stable/union')
    for rule in ('current','suffix','trigger'):
        equal('stable/'+rule,'change/'+rule)
    require([outcome['change/'+r] for r in RULES[2:]] ==
            [(0,0,0),(93,0,0),(93,93,93),(93,93,93),(93,91,91),(93,93,93)],'delivery')
    require(timing['change/current'] == (5246,5320,1,1,7,0) and
            timing['change/inline'] == (5320,5320,851,840,4905,56), 'change timing')
    require({k:r['offered']-r['issued250'] for k,r in doc['metrics'].items()
             if r['offered']!=r['issued250']} == {'change/trigger/1':1,'late/union/0':1},'deadline')


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    d = source('472',REV,'consumer',('capture471.py','capture470.py','results471.json',
              '@phase_pending467b.py','@phase_source467c.py','@phase_handoff469.py','@phase_scope467.py'))
    old = reference('471','0a740d6868ba8554c11e7f3fd11e071bc376df6aa93aa11f90ee2417b5dbbcd0')
    validate(d,old)
    checks = [('counts','r06/missing/2',None),('metrics','stable/current/1','correct'),
              ('metrics','identical/inline/5','same'),('metrics','copy/control/0','forwarded'),
              ('metrics','change/inline/0','before_issue'),('metrics','change/current/5','strict'),
              ('metrics','stable/open/1','error'),('pairs','identical/trigger/5','joint'),
              ('pairs','copy/inline/5','stopped'),('pairs','stable/current/5','routine'),
              ('pairs','change/inline/1','strict'),('pairs','unknown_codes/union/2','h')]
    for section,key,field in checks:
        edited = deepcopy(d)
        if field is None:
            edited[section][key] += 1
        else:
            edited[section][key][field] += 1
        try:
            validate(edited,old)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',section,key,field))
    require(digest(d) == '35f53e68f61a5f809109478d0a799b359eb7b897650f651661515128c41d332c','472 totals')
    print('472 verified: 2660 paired windows, 8 missing. 7 modes x 8 rules. Rejected',len(checks),'edits.')
    print('Change: current/inline/trigger joint 93/93, suffix 91/93. Copy and identical joint 0/93.')
    print('Change strict current 1/5320, inline 840/5320. Aggregate checks only, no clock replay.')


if __name__ == '__main__':
    main()
