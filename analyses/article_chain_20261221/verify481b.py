"""Reconcile 481B margins with the frozen plan, without loading traces or models.

Each race has one actual reader. The ten SQLite receipts are dependent.
The timing sample and the per-race matches cannot be reconstructed from
quantiles or aggregate tables. The fingerprint locks their published summary.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import digest, size

REV = '79f87bbf2b600576cb77f95044bc94dba0fca89b'
FP = '9302c99b245c3e014fa1b12964ae934e297abfe3718a5fb268f58ff2d030f492'
KINDS = ['different', 'same']
MODES = 'keep retry lost silent outside'.split()
RULES = 'first union current direct9 joint local local9 local_joint'.split()
PAIRS = [('first', 'local'), ('current', 'local'), ('local9', 'local'),
         ('local', 'local_joint'), ('local9', 'local_joint'), ('direct9', 'local9')]
PHASES = ['q'+str(q) for q in range(6)]
N = 2 * 96 * 5
CLOCK = ['begin_prepared', 'begin_release', 'release_take', 'take_ready',
         'control', 'first_received'] + ['choose_'+r for r in RULES]
ASSIGN = 'n reader1 active identical receipts stale unknown missing_local'
OUT = 'n h e own strict lead early first_read same_clock faster before'
CHANGES = 'n gain loss fixed harm strict_gain strict_loss'


def total(rows):
    result = Counter()
    for row in rows:
        result.update(row)
    return result


def margin(row, n, key):
    size(row, OUT, key)
    count,h,e,own,strict,lead,early,first,equal,fast,before = numbers(row, OUT)
    require(count == n > 0 and h+e <= n and before+equal <= n, key)
    # Intersection of the own-time condition with correct singleton answers.
    require(max(0, h+before-n) <= own <= min(h,before), key)
    require(fast <= before and max(0,own+fast-before) <= strict <= min(own,fast), key)
    # The methods are sequential. A non-leading method cannot precede
    # the first read. early is the intersection of lead and strict.
    require(max(0,lead+own-n) <= first <= min(lead,own), key)
    require(max(0,first+strict-own) <= early <= min(first,strict), key)
    require(before == n and equal == 0, (key, 'observed pre-read margin'))


def paired(x, y, changes, key):
    size(changes, CHANGES, key)
    n = changes['n']
    require(n == x['n'] == y['n'], key)
    both = {}
    for col, gain, loss in [('h','gain','loss'), ('e','harm','fixed'),
                            ('strict','strict_gain','strict_loss')]:
        common = x[col]-changes[loss]
        require(common == y[col]-changes[gain] >= max(0,x[col]+y[col]-n), (key,col))
        both[col] = common
    require(both['strict'] <= both['h'], key)
    require(changes['strict_gain'] <= changes['gain']+x['h']-x['strict']
            and changes['strict_loss'] <= changes['loss']+y['h']-y['strict'], key)
    # After removing H/H and E/E, the other H and E counts can only be
    # matched off the respective diagonals in an H/E/uncertain table.
    left = n - both['h'] - both['e']
    require(changes['gain']+changes['loss'] <= left and
            changes['harm']+changes['fixed'] <= left, key)


def match_masks(kind, mode, rows, pairs, key):
    def equal(a,b):
        require(numbers(rows[a],'h e') == numbers(rows[b],'h e'), (key,a,b))
        if (a,b) in pairs:
            require(numbers(pairs[a,b], 'gain loss fixed harm') == (0,0,0,0), (key,a,b))
    if kind == 'same' or mode == 'keep':
        equal('first','local')
    if kind == 'same' or mode in ('keep','retry'):
        equal('current','local')
        equal('direct9','local9')
        equal('joint','local_joint')
    if kind == 'same' or mode == 'lost':
        equal('union','current')
    if kind == 'same' or mode == 'outside':
        equal('union','local')
    if mode in ('silent','outside'):
        equal('first','current')
        require(numbers(pairs['first','local'], 'gain loss fixed harm') ==
                numbers(pairs['current','local'], 'gain loss fixed harm'), key)
    union = rows['union']
    for selector in ('first','current','local'):
        require(union['h'] <= rows[selector]['h'] and union['e'] <= rows[selector]['e'], key)
    if mode != 'keep':
        # With handback, first and local cover both contexts. Outside,
        # local is itself the union. An OR is correct iff both masks
        # are correct. It excludes the truth iff both masks exclude it.
        pair = pairs['first','local']
        require(union['h'] == rows['first']['h']-pair['loss'] and
                union['e'] == rows['first']['e']-pair['fixed'], (key,'union'))
    for reg, loc in [('current','local'),('direct9','local9'),('joint','local_joint')]:
        if mode not in ('lost','outside'):
            continue
        small, wide = (loc,reg) if mode=='lost' else (reg,loc)
        require(rows[wide]['h'] <= rows[small]['h'] and rows[wide]['e'] <= rows[small]['e'], key)
        if (reg,loc) in pairs:
            fields = 'loss fixed' if mode=='lost' else 'gain harm'
            require(numbers(pairs[reg,loc], fields) == (0,0), (key,fields))


def ranks(ns):
    n,lo,med,p95,hi = ns
    return [(1,lo),((n+1)//2,med),((95*n+99)//100,p95),(n,hi)]


def timing(doc, mode, summary):
    stats = {k:doc['ns'][mode+'/'+k] for k in CLOCK}
    for k,values in stats.items():
        require(len(values)==5 and all(type(v) is int and v>=0 for v in values), (mode,k))
        require(values[0] == (summary['lead'] if k=='first_received' else 2*N)
                and values[1:] == sorted(values[1:]), (mode,k))
    require(0 < summary['lead'] <= 2*N and stats['first_received'][-1] < 250_000_000, mode)
    prep,release = stats['begin_prepared'],stats['begin_release']
    require(all(x<=y for x,y in zip(prep,release)), (mode,'setup'))
    floor = stats['release_take'][1]+stats['take_ready'][1]
    for i, duration in ranks(stats['first_received']):
        # A subset's i-th completion cannot predate the i-th release.
        require(duration >= floor + max(v for j,v in ranks(release) if j<=i), mode)
    for r in RULES:
        fast = sum(doc['by'][f'{k}/{mode}/{r}/{q}']['faster'] for k,q in product(KINDS,PHASES))
        # Sharp necessary inequalities from ranks. A strict win requires
        # choose < min(open,copy), including at tied clock readings.
        for i,x in ranks(stats['choose_'+r]):
            for j,y in ranks(stats['control']):
                if x < y:
                    require(fast >= i-j+1, (mode,r,'minimum wins'))
                else:
                    require(fast <= 2*N+i-j-1, (mode,r,'maximum wins'))


def validate(doc):
    s = doc['seal']
    require(set(doc)=={'seal','assignments','by','comparisons','ns'} and
            (s['blocks'],s['n'],s['kinds'],s['modes'],s['rules']) ==
            (9600,96,KINDS,MODES,['open','copy']+RULES), 'design')
    groups = {f'{k}/{m}' for k,m in product(KINDS,MODES)}
    require(set(doc['assignments'])==groups and
            set(doc['by'])=={f'{g}/{r}/{q}' for g,r,q in product(groups,RULES,PHASES)} and
            set(doc['comparisons'])=={f'{g}/{a}/{b}/{q}' for g,(a,b),q in product(groups,PAIRS,PHASES)}
            and set(doc['ns'])=={f'{m}/{c}' for m,c in product(MODES,CLOCK)}, 'cell coverage')
    for group in sorted(groups):
        kind,mode = group.split('/')
        row = doc['assignments'][group]
        size(row,ASSIGN,group)
        require(numbers(row,'n receipts identical stale unknown missing_local') ==
                (N,N*10,N*(kind=='same'),N*(mode in ('silent','outside')),
                 N*(mode=='lost'),N*(mode=='outside')), group)
        require(row['reader1']<=N and row['active']<=N, group)
        calls = leads = 0
        for q in PHASES:
            key = group+'/'+q
            rows = {r:doc['by'][f'{group}/{r}/{q}'] for r in RULES}
            pairs = {(a,b):doc['comparisons'][f'{group}/{a}/{b}/{q}'] for a,b in PAIRS}
            count = rows['first']['n']
            require(count == N-row['active'] if q=='q0' else count<=2*s['n'], key)
            calls += count
            for r,x in rows.items():
                margin(x,count,(key,r))
                leads += x['lead']
            require(sum(x['lead'] for x in rows.values()) <= count, (key,'leaders'))
            for (a,b),v in pairs.items():
                paired(rows[a],rows[b],v,(key,a,b))
            match_masks(kind,mode,rows,pairs,key)
        require(calls==N and leads<=N, group)
    for m in MODES:
        timing(doc,m,total(v for k,v in doc['by'].items() if k.split('/')[1]==m))
    require(numbers(total(doc['assignments'].values()),'n receipts active reader1') ==
            (9600,96000,4853,4600), 'race totals')
    require(numbers(total(doc['by'].values()),OUT) ==
            (76800,37278,30158,37278,14841,7673,315,3699,0,31701,76800), 'method totals')
    for kind,expected in [('different',(3767,116,1662)),('same',(2446,2354,1004))]:
        rows = total(doc['by'][f'{kind}/{m}/local/{q}'] for m,q in product(MODES,PHASES))
        require(numbers(rows,'h e strict')==expected,kind)
    comp = doc['comparisons']
    for m in ('lost','silent'):
        x = total(comp[f'different/{m}/current/local/{q}'] for q in PHASES)
        require(numbers(x,'gain loss fixed harm')==(915,int(m=='silent'),915*int(m=='silent'),1)
                and comp[f'different/{m}/current/local/q0']['harm']==1, m)
    require(comp['different/outside/current/local/q1']['loss']==1, 'outside q1')
    require(all(5*x['strict'] < 4*x['n'] for x in doc['by'].values()), 'strict target')
    require(sum(5*x['h'] >= 4*x['n'] and 20*x['e'] <= x['n']
                for x in doc['by'].values())==65, 'untimed targets')


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=source('481b',REV,'claim',extra=('capture481a.py','capture470.py','capture471.py',
             'capture480c.py','capture480b.py','@phase_cross481a.py','@phase_recency480c.py',
             '@phase_handoff469.py','@phase_pending467b.py','@phase_scope467.py'))
    validate(d)
    edits=[('assignments','same/keep','identical'), ('assignments','different/retry','receipts'),
           ('assignments','same/lost','unknown'),('assignments','different/outside','missing_local'),
           ('assignments','different/silent','stale'),('by','same/keep/current/q1','h'),
           ('by','different/silent/local/q0','e'),('by','different/outside/union/q2','h'),
           ('by','same/retry/joint/q2','first_read'),('by','same/lost/local9/q4','same_clock'),
           ('by','different/keep/first/q5','early'),('by','different/lost/local_joint/q3','strict'),
           ('comparisons','same/keep/first/local/q0','strict_gain'),
           ('comparisons','different/silent/current/local/q0','harm'),
           ('comparisons','different/lost/current/local/q0','fixed'),
           ('comparisons','different/outside/current/local/q1','loss'),
           ('comparisons','same/retry/direct9/local9/q2','gain'),
           ('ns','retry/first_received',0),('ns','keep/choose_first',0),('ns','lost/control',0)]
    for section,key,field in edits:
        other=deepcopy(d)
        other[section][key][field]+=1
        try:
            validate(other)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',section,key,field))
    require(digest(d)==FP,'481b aggregate')
    print('481b: 9600 races, 96000 dependent reads, 10 assignment rows, 480 outcome rows,')
    print('360 paired comparisons, 70 timing summaries;',len(edits),'alterations rejected.')
    print('Untimed targets: 65/480. Strict local targets: 0/480.')
    print('Local vs current: lost and silent each add one q0 exclusion.')
    print('One actual reader per race. No paired role outcomes or archive transition time.')


if __name__=='__main__':
    main()
