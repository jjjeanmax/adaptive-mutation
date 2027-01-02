"""Offline audit of 473 against the separately counted 471 transitions.

The archive's ended_s is available only on the scenario lane in R05/R06.
It comes from the same experiment as the labels. Availability to a live
observer, per-request equality and delivery times cannot be checked here.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify462 import source, numbers, require
from verify470 import digest, reference, size

REV = '39a1b8c6fac90350b2c74d8401712c1be676a87e'
SOURCES = ('r04', 'r05', 'r06')
CHANNELS = ['none', 'fifth', 'full']
RULES = 'base reset instance both direct ungated uncertain code'.split()
Q = '012345'


def total(rows):
    return sum(map(Counter, rows), Counter())


def first(row, ref, observed, key):
    size(row, 'n seen first250 h h250 e' if ref.get('seen') else 'n', key)
    fields = 'n seen first250'
    require(numbers(row, fields) == numbers(ref, fields) == numbers(observed, fields), key)
    n, seen, early, h, h250, e = numbers(row, fields+' h h250 e')
    # All seen entries are singletons. No late first request except at q0.
    require(early <= seen == h+e <= n and early in (0, seen), key)
    require(h250 == (h if early else 0), key)


def archive(d, old, edge, src, channel, rule):
    prefix = f'{src}/{channel}/{rule}/'
    base = f'{src}/{channel}/base/'
    tab = edge[src]
    origins = Counter()
    for q in Q:
        k, b = prefix+q, base+q
        x = Counter(d['by'][k])
        ref = old['by'][b]
        fields = 'n h e routine routine_h routine_e'
        size(d['by'][k], fields+(' diff added removed' if x['diff'] else ''), k)
        require(x['n'] == ref['n'] and x['diff'] <= x['n'], k)
        require(x['added']+x['removed'] <= x['diff'] and
                x['added'] <= ref['n']-ref['e'] and x['removed'] <= ref['e'], k)
        require(x['e'] == ref['e']+x['added']-x['removed'], k)
        # A wrong singleton can change into another wrong singleton.
        require(x['diff']-x['added']-x['removed'] <= ref['e']-x['removed'], k)
        if rule != 'direct':
            require(x['diff'] == x['removed'] and (not x['diff'] or q in '01'), k)
        routine = tab['totals']['routine'] if q == '0' else 0
        ambiguous = x['n']-x['h']-x['e']
        require(x['routine'] == routine and x['routine_h'] <= x['h'] and
                x['routine_e'] <= x['e'] and x['routine_h']+x['routine_e']+ambiguous == routine, k)
        require(ambiguous >= 0 and (not ambiguous or rule == 'uncertain' and q == '0'), k)
        y = d['entry'][k]
        first(y, old['entry'][b], tab['target/'+q], k)
        require(y.get('h', 0) <= x['h']-x['routine_h'] and
                y.get('e', 0) <= x['e']-x['routine_e'], k)
        if q == '0':
            require(x['n']-routine == tab['totals']['scenario_q0'] and
                    x['e']-x['routine_e'] == y.get('e', 0), k)
        if rule == 'base':
            require(not x['diff'] and numbers(x, 'h e') == numbers(ref, 'h e') and
                    y == old['entry'][b], k)
        if rule in ('instance', 'reset'):
            if rule == 'reset':
                require(numbers(x, 'routine_h routine_e') ==
                        numbers(d['by'][b], 'routine_h routine_e'), k)
            else:
                require(y == old['entry'][b] and (q == '0' or not x['diff']), k)
        if rule not in ('base', 'instance', 'direct'):
            require(y == d['entry'][f'{src}/{channel}/reset/{q}'], k)
            if q in '2345':
                require(y == old['entry'][b], k)
            if q == '1':
                require(x == Counter(d['by'][f'{src}/{channel}/reset/1']), k)
        if rule == 'code':
            require(x == Counter(d['by'][f'{src}/{channel}/ungated/{q}']), k)
        if rule == 'uncertain':
            both = d['by'][f'{src}/{channel}/both/{q}']
            require(x['e'] == both['e'] and x['h'] == d['by'][f'{src}/{channel}/reset/{q}']['h'], k)
        if k in d['origin']:
            z = d['origin'][k]
            first(z, old['origin'][b], tab[f'actual/{q}>1'], k)
            origins.update(z)
            if rule in ('base', 'instance') or (q != '0' and rule != 'direct'):
                require(z == old['origin'][b], k)
            elif q == '0':
                require(z['e'] == 0, k)
    require(origins == Counter(d['entry'][prefix+'1']), prefix)


def validate(d, old, edge):
    meta = d['seal']
    require(meta['rules'] == RULES and meta['channels'] == CHANNELS and
            meta['states'] == [1943, 120] and meta['blocks'] == 324, 'design')
    info = {}
    for src, changes in zip(SOURCES, (26, 61, 183), strict=True):
        tab = edge[src]
        info[src+'/sessions'] = tab['totals']['sessions']
        info[src+'/changed'] = changes
        info[src+'/boundary'] = tab['target/0']['next_episode']
        require(bool(info[src+'/boundary']) == ('episode_logs' in tab['totals']), src)
    size(d['info'], ' '.join(info), 'availability')
    require(d['info'] == info and [info[s+'/boundary'] for s in SOURCES] == [0, 218, 655], 'source')
    for section in ('by', 'entry', 'origin'):
        keys = {f'{s}/{c}/{r}/{q}' for s,c,r,q in product(SOURCES, CHANNELS, RULES, Q)
                if f'{s}/{c}/base/{q}' in old[section]}
        require(set(d[section]) == keys, section)
    for args in product(SOURCES, CHANNELS, RULES):
        archive(d, old, edge, *args)
    for i,c in enumerate(CHANNELS):
        for r in RULES:
            def rows(section, phases=Q):
                return total(v for k,v in d[section].items() if f'/{c}/{r}/' in k and k[-1] in phases)
            x, y, z = (rows(t) for t in ('by', 'entry', 'origin'))
            require(numbers(x, 'n routine') == (231656, 150980), (c,r))
            require(numbers(y, 'n seen first250') == (3599, 3507, 2660) and
                    z['n'] == 1210 and rows('entry','0')['h250'] == 0, (c,r))
            if r == 'direct':
                require(numbers(x, 'diff added removed') ==
                        [(21805,21263,530), (14975,14543,424), (14943,14546,389)][i], c)
                continue
            reset = r not in ('base', 'instance')
            gain = ([4, 3][i-1] if i and r in ('code','ungated') else
                    2 if r not in ('base','reset') else 0)
            require(x['routine_e'] == [1015,767,705][i]-gain, (c,r))
            require(rows('by','0')['removed'] == 11*reset+gain, (c,r))
            require(rows('by','1')['removed'] == [11,15,15][i]*reset, (c,r))
            require(z['e'] == ([57,35,26] if reset else [67,49,41])[i], (c,r))

    def primary(r):
        p = 'r06/none/'+r+'/'
        return (d['entry'][p+'1']['h250'], d['by'][p+'0']['routine_e'],
                tuple(d['entry'][p+q]['h250'] for q in '2345'))
    h, e, later = primary('base')
    require((h,e,later) == (835,738,(518,293,151,66)), 'R06 baseline')
    for r in RULES:
        a,b,v = primary(r)
        passes = a > h and b <= e and all(t >= u for t,u in zip(v,later,strict=True))
        require(passes == (r not in ('base','instance','direct')), r)
    require(primary('both') == primary('code') == (843,736,later) and
            primary('reset') == (843,738,later) and primary('direct') == (843,12205,(0,0,6,0)), 'R06')


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    extras = ('capture471.py','capture470.py','capture467.py','capture462b.py',
              'results471.json','edges471.json','@phase_pending467b.py',
              '@phase_handoff469.py','@phase_scope467.py')
    d = source('473', REV, 'route', extras)
    old = reference('471','0a740d6868ba8554c11e7f3fd11e071bc376df6aa93aa11f90ee2417b5dbbcd0')
    edge = json.loads((HERE/'edges471.json').read_text(encoding='utf8'))
    require(digest(edge) == 'aeb3bf1ee3735c86ced14c01845e022956a3783119ce55348aaab41d0285d0fe','edges')
    validate(d,old,edge)
    edits = [('info','r04/boundary',None), ('info','r06/boundary',None),
             ('by','r04/none/base/0','routine'), ('by','r06/fifth/instance/0','removed'),
             ('by','r06/full/direct/1','added'), ('by','r05/none/direct/0','diff'),
             ('by','r06/none/both/0','routine_e'), ('by','r06/fifth/code/0','h'),
             ('entry','r04/full/base/0','n'), ('entry','r06/none/reset/1','h250'),
             ('entry','r06/none/both/2','first250'), ('entry','r06/full/uncertain/5','seen'),
             ('origin','r05/fifth/both/0','e'), ('origin','r06/none/base/4','n')]
    for section,key,field in edits:
        a = deepcopy(d)
        if field is None:
            a[section][key] += 1
        else:
            a[section][key][field] += 1
        try:
            validate(a,old,edge)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',section,key,field))
    require(digest(d) == 'bc5b89d7ef80938137169e9aa6f828d4f7d1f05ac3bc8b9b407fa4c553ea5f52', '473 totals')
    print('473 verified. 231656 requests, 3599 transitions, 2660 early observations.',len(edits),'edits rejected.')
    print('R06 no codes, q1 early hits /879: base 835, reset/both/code 843. All eight gains follow q0.')
    print('Routine errors /111301: base/reset 738, both/code 736. No routine boundary input.')
    print('Scenario boundaries R04/R05/R06: 0/218/655. No live timing or independent boundary evidence.')


if __name__ == '__main__':
    main()
