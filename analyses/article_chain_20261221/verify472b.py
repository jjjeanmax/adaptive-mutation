"""Verify the frozen 472b summaries, without loading traces or running the model.

Early H and strict refer to the read. Correct and release refer to the first
recipient after the read. Neither timestamp measures a completed delivery.
Per-event matches and the individual clock samples are not in these tables.
"""
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import reference, digest, size
from verify472 import N, total, OUTCOME

REV = '1f222cf72baac5ff3794b7469d989656e94542e6'
MODES = 'stable switch forward hidden identical bypass'.split()
RULES = 'open control first once each suffix trigger'.split()
FIELDS = ('offered same early_h early_e strict correct error issued250 '
          'release held received forwarded loss')
BASE = 'offered same correct error held received loss'
PAIR = 'n h e strict'


def compare472(mode, rule, m, p, old):
    # A different draw chooses the single duplicated history in identical.
    # Hidden/first swaps recipients under missing codes, absent from 472.
    if mode == 'identical' or (mode == 'hidden' and rule == 'first'):
        return
    before = {'stable':'stable','switch':'change','forward':'change',
              'hidden':'unknown_codes','bypass':'copy'}[mode]
    mapped = 'current' if rule in ('once','each') else rule
    name = f'{before}/{mapped}/'
    for q,r in enumerate(m):
        x = old['metrics'][name+str(q)]
        require(numbers(r,BASE) == numbers(x,BASE), (mode,rule,q,'472 primary'))
        if rule in ('once','each'):
            x = old['metrics'][f'{before}/union/{q}']
        elif rule in ('suffix','trigger') and not (mode == 'hidden' and rule == 'trigger'):
            x = old['metrics'][f'late/{rule}/{q}']
        require(numbers(r,'early_h early_e') == numbers(x,'correct error'),
                (mode,rule,q,'472 early'))
    for q,r in enumerate(p,1):
        x = old['pairs'][name+str(q)]
        require(numbers(r,'n h e') == numbers(x,'n h e'), (mode,rule,q,'472 pair'))
    if mode in ('stable','switch','bypass'):
        require(numbers(p[-1],OUTCOME) == numbers(old['pairs'][name+'5'],OUTCOME), name)


def verify_delivery(mode,rule,m,p):
    tag = (mode,rule)
    repeat = mode not in ('stable','switch')
    gated = repeat and mode != 'bypass' and rule not in ('first','once')
    n = N[5]
    ok,stopped,joint = numbers(p[-1],OUTCOME)
    require(ok == n-m[0]['loss'] and joint <= min(ok,stopped) and
            joint >= ok+stopped-n and stopped <= m[5]['held'], tag)
    if not repeat:
        require(not sum(r['forwarded'] for r in m) and stopped == m[5]['held'], tag)
    elif gated:
        # Forwarded counts are grouped by the PRIMARY. Outside q5 no one is
        # blocked. In mirrored q5 cases a copy requires both primary permits.
        copies_to_target = m[0]['forwarded'] - (N[0]-n)
        require(all(r['forwarded']==r['offered'] for r in m[1:5]), tag)
        require(0 <= copies_to_target == m[5]['forwarded'] <= min(ok,m[5]['received']),tag)
        require(stopped == m[5]['held'] and joint == ok-copies_to_target, tag)
    else:
        # Either primary release is enough for the target in this regime.
        require(all(r['forwarded']==r['received'] for r in m),tag)
        require(joint == 0 and max(0,m[5]['held']-ok) <= stopped <= n-ok,tag)
    if mode == 'identical':
        require(ok+stopped == n and not joint and m[0]['held']==m[5]['held'],tag)
    if not repeat or gated:
        require(joint == p[-1]['h'],tag)


def arm(mode,rule,m,p):
    tag = (mode,rule)
    for q,r in enumerate(m):
        key = (*tag,q)
        size(r,FIELDS,key)
        n,s,h,e,t,c,x,d,g,w,a,f,l = numbers(r,FIELDS)
        require(n == N[q] and s == (n if mode == 'identical' else 0),key)
        require(t <= h <= n-e and g <= c <= n-x and g <= d == n,key)
        require(a+w == n and f <= a and l == (w if not q else 0),key)
        if rule in ('open','control'):
            require(h == e == c == x == w == 0,key)  # all phases, mask 63
        if rule == 'first' or mode == 'identical':
            require((h,e) == (c,x),key)
        else:
            require(h <= c and e <= x,key)  # early union includes later mask
        if q in (1,2,3,4):
            require(not w,key)
            if rule in ('suffix','trigger'):
                require(c == x == 0,key)
        if q == 5:
            require(c == w,key)
    for q,r in enumerate(p,1):
        key = (*tag,'pair',q)
        size(r,PAIR+' '+OUTCOME if q==5 else PAIR,key)
        n,h,e,t = numbers(r,PAIR)
        require(n==N[q] and h<=min(n-e,m[q]['correct']) and
                e>=m[q]['error'] and t<=min(h,m[q]['strict']),key)
        if rule != 'first' or mode != 'stable':
            require(not t,key)
    a,b = total(m[1:]),total(p)
    require(m[0]['correct']+a['correct']-N[0] <= b['h'] <= m[0]['correct'],tag)
    require(m[0]['error'] <= b['e'] <= m[0]['error']+a['error'],tag)
    require(m[0]['strict']+a['strict']-N[0] <= b['strict'] <= m[0]['strict'],tag)
    if mode == 'identical':
        require(b['h']==0 and m[0]['received']==a['received'],tag)
        if rule in ('first','once','each'):
            require(b['e']==N[0] and m[0]['correct']+a['correct']<=N[0],tag)
        elif rule in ('suffix','trigger'):
            require(m[0]['error']==m[5]['correct'] and m[0]['correct']==m[5]['error'],tag)
    verify_delivery(mode,rule,m,p)


def validate(doc,old):
    seal = doc['seal']
    require(seal['modes']==MODES and seal['rules']==RULES and seal['states']==1943,'plan')
    counts = doc['counts']
    require(counts==old['counts'] and seal['blocks']==old['seal']['blocks']==2668,'windows')
    require({k:v for k,v in counts.items() if '/missing/' in k}==
            {'r06/missing/2':2,'r06/missing/3':2,'r06/missing/4':4},'missing')
    for q in range(1,6):
        require(sum((-v if '/missing/' in k else v) for k,v in counts.items()
                    if k.endswith('/'+str(q)))==N[q],q)
    for section,qs in [('metrics',range(6)),('pairs',range(1,6))]:
        require(set(doc[section])=={f'{mode}/{rule}/{q}' for mode,rule,q
                                    in product(MODES,RULES,qs)},section)
    logic, outcome, clocks = {},{},{}
    for mode,rule in product(MODES,RULES):
        k = mode+'/'+rule
        m = [doc['metrics'][k+'/'+str(q)] for q in range(6)]
        p = [doc['pairs'][k+'/'+str(q)] for q in range(1,6)]
        arm(mode,rule,m,p)
        compare472(mode,rule,m,p,old)
        logic[k] = ([numbers(r,BASE+' early_h early_e') for r in m],
                    [numbers(r,'n h e') for r in p])
        outcome[k] = numbers(p[-1],OUTCOME)
        clocks[k] = numbers(total(m),'early_h strict correct release')+(total(p)['strict'],)
    for mode in MODES:
        require(logic[mode+'/once']==logic[mode+'/each'],mode)
        require(logic[mode+'/open']==logic[mode+'/control'],mode)
        if mode not in ('forward','hidden'):
            require(outcome[mode+'/each']==outcome[mode+'/once'],mode)
    for rule in RULES:
        require(logic['switch/'+rule]==logic['forward/'+rule]==logic['bypass/'+rule],rule)
        require(outcome['bypass/'+rule][-1]==outcome['identical/'+rule][-1]==0,rule)
    require(logic['identical/first']==logic['identical/each'],'identical')
    for mode,trigger in [('forward',93),('hidden',0)]:
        require([outcome[mode+'/'+rule] for rule in RULES] ==
                [(93,0,0),(93,0,0),(0,0,0),(93,0,0),(93,93,93),
                 (93,91,91),(93,trigger,trigger)],mode)
    require(clocks['forward/each']==(47,0,5254,8,0) and
            clocks['hidden/each']==(65,0,5223,10,0) and
            clocks['stable/first']==(5254,881,5254,1289,64),'timing')


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=source('472b',REV,'delivery',('capture472.py','results472.json','capture471.py',
             'capture470.py','@phase_consumer472.py','@phase_handoff469.py',
             '@phase_source467c.py','@phase_pending467b.py','@phase_scope467.py'))
    old=reference('472','35f53e68f61a5f809109478d0a799b359eb7b897650f651661515128c41d332c')
    validate(d,old)
    edits=[('metrics','forward/each/0','forwarded'),('metrics','forward/each/1','release'),
           ('metrics','hidden/once/0','early_h'),('metrics','identical/trigger/5','held'),
           ('metrics','switch/control/2','correct'),('metrics','stable/first/3','strict'),
           ('pairs','bypass/each/5','stopped'),('pairs','identical/each/5','joint'),
           ('pairs','hidden/trigger/5','routine'),('pairs','forward/suffix/5','joint'),
           ('pairs','hidden/first/2','strict'),('counts','r06/missing/4',None)]
    for section,key,field in edits:
        other=deepcopy(d)
        if field is None:
            other[section][key]+=1
        else:
            other[section][key][field]+=1
        try:
            validate(other,old)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',section,key,field))
    require(digest(d)=='d863f1caf28979106387fb632a50a9ec3f90f58517164df5690408b24e8a0bbf','472b totals')
    print('472b verified, 2660 pairs and 8 missing. 6 modes x 7 rules. Rejected',len(edits),'edits.')
    print('Forward joint once/each/suffix/trigger 0/93/91/93 of 93. Hidden 0/93/91/0.')
    print('Bypass and identical joint 0. Forward each: strict 0, release 8 of 5320. No clock replay.')


if __name__ == '__main__':
    main()
