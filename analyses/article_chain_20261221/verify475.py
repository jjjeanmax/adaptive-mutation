"""Verify 475 offline against the 463d chain and the independent 471 clock.

The 471 denominators here are scenario transitions and client receipts.
Assigned service records have a different count. Clocks in this check say
nothing about when a live estimate could reach the resource owner.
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

REV = '70d334baf9703640dcfb12e748832bdd1b8c35d9'
SPLITS = ('r04/test', 'r05/test', 'r06/held_out_test')
ARCHIVES = ('r04', 'r05', 'r06')
MODES = ('full', 'loss', 'hidden', 'none')
RULES = ('chain', 'plain', 'timed', 'service', 'recover', 'direct')
COMBOS = [m+'/'+r for m, r in product(MODES, RULES) if r != 'chain' or m in MODES[:2]]
N = 204783


def clocks():
    edges = json.loads((HERE/'edges471.json').read_text(encoding='utf8'))
    require(digest(edges) == 'aeb3bf1ee3735c86ced14c01845e022956a3783119ce55348aaab41d0285d0fe',
            '471 clock reference')
    windows = {}
    for split, src, sessions in zip(SPLITS, ARCHIVES, (24, 36, 216), strict=True):
        tab = edges[split]
        require(tab['totals']['sessions'] == sessions, split)
        for q in range(6):
            total = Counter()
            for label, x in tab.items():
                if label.startswith('actual/') and label.endswith('>'+str(q)):
                    total.update(x)
            require(total['n'] == total['receipt250'] + total['no_receipt250'], split)
            windows[src, q] = (total['n'], total['no_receipt250'])
    for q in range(6):
        windows['all', q] = tuple(map(sum, zip(*(windows[s, q] for s in ARCHIVES))))
    require([windows['all', q] for q in range(6)] ==
            [(809,809), (1049,0), (628,2), (358,2), (191,4), (81,0)], 'windows by phase')
    return windows


def check_cell(t, w, k):
    size(t, 'n h e', k)
    size(w, 'n hit first e clean empty', k)
    require(t['h'] + t['e'] <= t['n'], k)
    active = w['n'] - w['empty']
    require(w['first'] <= w['hit'] <= min(active, t['h']) and
            w['e'] <= min(active, t['e']) and active <= t['n'], k)
    # hit and exclusion may occur in the same window on distinct receipts.
    overlap = w['hit'] - w['clean']
    require(0 <= overlap <= w['e'] and w['clean'] + w['e'] <= active, k)
    require(active + overlap <= t['n'] and
            active - w['clean'] - w['e'] <= t['n'] - t['h'] - t['e'], k)


def compare(doc, prefix):
    t, w = doc['returns'], doc['windows']
    # A wider union can lose both singleton hits and exclusions. Clean hits
    # may move either way. Removing the client code in hidden still uses the
    # same erased history as loss. For none only the recovered histories nest.
    wide = [(m+'/'+r, m+'/timed') for m in MODES for r in ('service', 'plain')]
    wide += [('hidden/'+r, 'loss/'+r) for r in RULES[1:]]
    wide += [('none/'+r, 'hidden/'+r) for r in ('recover', 'direct')]
    for a, b in wide:
        x, y = prefix.format(a), prefix.format(b)
        require(t[x]['h'] <= t[y]['h'] and t[x]['e'] <= t[y]['e'], (x,y))
        require(all(w[x][f] <= w[y][f] for f in ('first','hit','e')), (x,y))
    for a, b in [('full/timed','full/recover'), ('loss/recover','full/recover'),
                 ('loss/direct','full/direct')]:
        x, y = prefix.format(a), prefix.format(b)
        require(t[x] == t[y] and w[x] == w[y], (x,y))


def links(doc, mode):
    link = doc['links'][mode]
    size(link, 'n plain timed changed restored direct', mode)
    require(link['n'] == N and link['timed'] <= link['plain'] <= N, mode)
    for a, b, field in [('plain','timed','changed'), ('timed','recover','restored'),
                        ('recover','direct','direct')]:
        lower = 0
        upper = 0
        windows = Counter()
        for s, q in product(ARCHIVES, range(6)):
            k = f'{s}/{mode}/{{}}/q{q}'
            x, y = [doc['returns'][k.format(r)] for r in (a,b)]
            # Every change in outcome category requires a change of mask.
            # Two correct singletons on the same receipt are equal.
            dh, de = y['h']-x['h'], y['e']-x['e']
            lower += max(abs(dh), abs(de), abs(dh+de))
            upper += min(x['n'], 2*x['n']-x['h']-y['h'])
            p, r = [doc['windows'][k.format(name)] for name in (a,b)]
            windows.update({f:abs(p[f]-r[f]) for f in ('first','e','hit','clean')})
        require(max(lower, *windows.values()) <= link[field] <= upper, (mode, field))
    require((link['restored'] == 0) == (mode == 'full'), mode)


def validate(doc, old, clock):
    require(set(doc) == {'returns','windows','sessions','links','seal'}, 'sections')
    require(doc['seal']['states'] == [1943,120] and
            doc['seal']['blocks'] == old['seal']['blocks'] == 276, 'design')
    keys = {f'{s}/{tag}/q{q}' for s,tag,q in product((*ARCHIVES,'all'),COMBOS,range(6))}
    require(set(doc['returns']) == set(doc['windows']) == keys and
            set(doc['sessions']) == set(COMBOS) and set(doc['links']) == set(MODES), 'cells')
    for s, q in product((*ARCHIVES,'all'), range(6)):
        prefix = f'{s}/{{}}/q{q}'
        n = old['returns'][prefix.format('full/chain')]['n']
        for tag in COMBOS:
            k = prefix.format(tag)
            t, w = doc['returns'][k], doc['windows'][k]
            check_cell(t, w, k)
            require(t['n'] == n and numbers(w, 'n empty') == clock[s,q], k)
            for name in ('returns','windows'):
                row = doc[name][k]
                if tag.endswith('/chain'):
                    require(all(old[name][k][f] == v for f,v in row.items()), (k,'463d'))
                if s == 'all':
                    parts = [doc[name][f'{a}/{tag}/q{q}'] for a in ARCHIVES]
                    require(all(sum(p[f] for p in parts) == v for f,v in row.items()), k)
        compare(doc, prefix)
    summary = {}
    for tag in COMBOS:
        session = doc['sessions'][tag]
        size(session, 'n false', tag)
        require(session['n'] == 276 and session['false'] <=
                min(276, doc['returns'][f'all/{tag}/q0']['e']), tag)
        if tag.endswith('/chain'):
            require(session == old['sessions'][tag], tag)
        t, w = Counter(), Counter()
        for q in range(6):
            k = f'all/{tag}/q{q}'
            t.update(doc['returns'][k])
            row = doc['windows'][k]
            w.update(row)
            ok = 5*row['clean'] >= 4*row['n'] and 20*row['e'] <= row['n']
            require(ok == (q == 1 or (q > 1 and tag.split('/')[1] not in ('direct','service'))),
                    (k, 'window criteria'))
        require(t['n'] == N and numbers(w,'n empty') == (3116,817), tag)
        summary[tag] = numbers(t,'h e') + numbers(w,'clean e') + (session['false'],)
    for m in MODES:
        links(doc,m)
        a = doc['returns'][f'all/{m}/recover/q0']
        b = doc['returns'][f'all/{m}/direct/q0']
        require(a['e'] == 8 < b['e'] and summary[m+'/recover'][2] > summary[m+'/direct'][2],
                (m,'comparison'))
    for f in ('plain','timed','direct'):
        values = [doc['links'][m][f] for m in MODES]
        require(values[0] == values[1] <= values[2] <= values[3], f)
    require([summary[m+'/recover'] for m in MODES] ==
            [(202019,27,2264,19,3), (202019,27,2264,19,3),
             (201844,27,2263,19,3), (200025,26,2246,18,3)], 'recover')
    require([summary[m+'/direct'] for m in MODES] ==
            [(189923,12984,1020,1279,276), (189923,12984,1020,1279,276),
             (189771,12981,1020,1279,276), (188116,12927,1019,1279,276)], 'direct')
    return summary


def negative_checks(doc, old, clock):
    edits = [('returns','r04/full/chain/q0','h',-1),
             ('returns','all/none/recover/q5','e',1),
             ('windows','all/hidden/direct/q3','clean',1),
             ('windows','r06/loss/recover/q1','empty',1),
             ('windows','r04/full/chain/q0','hit',1),
             ('windows','all/none/timed/q5','first',2),
             ('sessions','loss/chain','false',1),
             ('sessions','full/recover','false',6),
             ('links','none','restored',-2000),
             ('links','full','timed',230),
             ('links','hidden','changed',-20),
             ('links','loss','direct',-1)]
    for table,k,f,delta in edits:
        bad = deepcopy(doc)
        bad[table][k][f] += delta
        try:
            validate(bad,old,clock)
        except ValueError:
            continue
        raise ValueError(('accepted alteration', k, f))
    return len(edits)


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    extra = ('capture463d.py','@phase_handoff469.py','@phase_scope467.py',
             '@phase_pending467b.py','results463d.json','capture463.py','capture459.py',
             'capture440.py','side440.py','capture471.py','capture470.py','capture467.py',
             '@phase_consensus463.py','@phase_resolution463d.py','edges471.json','edges471.py')
    doc = source('475', REV, 'echo', extra=extra)
    old = reference('463d','7517b161de11ffa179314056854bce644b9dc28f0cdbd7dc67268c012e5a7046')
    clock = clocks()
    totals = validate(doc, old, clock)
    count = negative_checks(doc, old, clock)
    require(digest(doc) == 'e475720353473fa50028b07357d0e728d0a8a8bd23852798d26528cbda89308d',
            '475 aggregate fingerprint')
    print('475 verified against 463d and 471.', count, 'alterations rejected.')
    print('276 sessions, 204783 returns, 3116 windows, 817 empty including all 809 q0.')
    for m in MODES:
        print(m, 'clean windows recover/direct/chain',
              *(totals.get(m+'/'+r, (0,0,'-'))[2] for r in ('recover','direct','chain')))
    print('Client receipt clock only. No live deadlines or independent incident labels.')


if __name__ == '__main__':
    main()
