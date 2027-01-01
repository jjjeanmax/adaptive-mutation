"""Local aggregate audit of 470 using 462c and 469 as independent references.

No archives, clock measurements or model imports. The commitment to individual
observations cannot be reproduced from the published summaries alone.
"""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify462 import source, numbers, require

REV = '7a2730456e621da75e043aacc4380004a3afec71'
R6 = 'r06/held_out_test'
# sessions, assigned, unassigned, q1 transitions, errors before/after, q0 cost
PARTS = {'r04/test':       (24,  9425,   56,   5,  4,  3, 0),
         'r04/validation': (12,  4762,   22,   3,  3,  3, 0),
         'r05/test':       (36, 24355,  314, 141,  8,  6, 2),
         'r05/validation': (36, 24428,  308, 148,  8,  6, 0),
         R6:               (216,168686,1950, 870, 44, 36, 3)}
ARMS = ['full','fifth','none','restore5','restore','blind','flagged','silent','oracle']
SENSORS = ['restore','blind','flagged','silent']
COMPARE = SENSORS+['restore5']
PHASES = '012345'
CODES = ('200','401','409')


def digest(d):
    return sha256(json.dumps(d,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def reference(tag, fingerprint):
    d = json.loads((HERE/f'results{tag}.json').read_text(encoding='utf8'))
    require(digest(d) == fingerprint, tag)
    return d


def size(x, fields, label):
    require(set(x) == set(fields.split()) and all(type(v) is int and v >= 0 for v in x.values()), label)


def subsets(row, ref, key):
    size(row,'n h e diff t th te' if row.get('t') else 'n h e diff',key)
    n,h,e,m,t,th,te = numbers(row,'n h e diff t th te')
    require(n == ref['n'] == h+e and th+te == t <= ref['w'] <= n, key)
    require(th <= h and te <= e and m <= n, key)
    return ref['w']-t


def openings(d, part, counts, totals):
    actual = None
    for arm in SENSORS:
        key = part+'/'+arm
        x = d['openings'][key]
        histogram = Counter()
        for pair,v in x.items():
            obs,hint = pair.split('/')
            require(obs in CODES and hint in (*CODES,'None') and type(v) is int and v > 0,key)
            histogram[obs] += v
            totals[arm][pair] += v
            if arm != 'silent':
                require(hint in ('None',obs), (key,'incorrect hint'))
            if arm == 'flagged':
                require(hint == 'None',key)
        if actual is None:
            actual = histogram
        require(histogram == actual, (key,'different openings'))
    # Each successful or rejected opening has a check, including a nested
    # opening. A retired instance (409) consumes no check. Some direct calls
    # lack a lane and some final checks can straddle the observation cut.
    rest = counts['votes']-counts['peer']-actual['200']-actual['401']
    require(0 <= rest <= counts['unassigned']+2*counts['sessions'],part)
    require(0 <= counts['votes']-5*counts['dropped'] <= 4*counts['sessions'],part)
    require(counts['restore_off'] == counts['blind_off'] == 0,part)
    require(counts['flagged_off'] == counts['silent_off'] == counts['sessions'],part)


def sessions(d,part,arm,rows,base):
    key = part+'/'+arm
    s = Counter(d['session'][key])
    n = PARTS[part][0]
    fields = {p+'/'+v for p,v in product(('delta','q1'),('-1','0','1'))}
    require(set(s) <= fields | {'added','removed','changed','diff'} and
            {'added','removed','changed','diff'} <= set(s),key)
    require(all(type(v) is int and v >= 0 for v in s.values()),key)
    require(s['diff'] == sum(x['diff'] for x in rows.values()),key)
    require(s['changed'] <= min(n,s['diff']) and bool(s['changed']) == bool(s['diff']),key)
    require(s['added']+s['removed'] <= s['diff'],key)
    delta = {q: rows[q]['e']-base[q]['e'] for q in PHASES}
    require(sum(delta.values()) == s['added']-s['removed'],(key,'pair difference'))
    require(sum(max(0,v) for v in delta.values()) <= s['added'],key)
    for name,effect in [('delta',sum(delta.values())),
                        ('q1',rows['1']['te']-base['1']['te'])]:
        minus,zero,plus = (s[f'{name}/{i}'] for i in (-1,0,1))
        require(minus+zero+plus == n and minus+plus <= s['changed'],key)
        require(minus <= s['removed'] and plus <= s['added'],key)
        require(plus-s['removed'] <= effect <= s['added']-minus,key)
        if not plus:
            require(effect <= -minus,key)
        if not minus:
            require(effect >= plus,key)
    return s


def validate(d, prev, old):
    seal = d['seal']
    require(set(d) == {'seal','by','session','openings','counts','into1'},'sections')
    require(seal['arms'] == ARMS and seal['sensors'] == SENSORS and
            seal['states'] == old['seal']['sizes'][-1] == 1943,'frozen design')
    for section,axes in [('counts',()), ('by',(ARMS,PHASES)),
                         ('session',(COMPARE,)), ('openings',(SENSORS,))]:
        require(set(d[section]) == {'/'.join(t) for t in product(PARTS,*axes)},section)
    origins = {p: ('234' if p.startswith('r04') else '02345' if p == R6 else '0234') for p in PARTS}
    require(set(d['into1']) == {f'{p}/{a}/{q}' for p in PARTS for a in ARMS for q in origins[p]},'into1')
    sums = {a:Counter() for a in ARMS}
    hints = {s:Counter() for s in SENSORS}
    pairs = {a:Counter() for a in COMPARE}
    incoming = {a:Counter() for a in ARMS}
    phases = {(a,q):Counter() for a,q in product(ARMS, PHASES)}
    starts = 0
    for p,(ns,n,miss,t,before,after,cost) in PARTS.items():
        counts = d['counts'][p]
        size(counts,'sessions assigned unassigned votes peer dropped restore_off blind_off flagged_off silent_off',p)
        require(numbers(counts,'sessions assigned unassigned') == (ns,n,miss),p)
        openings(d,p,counts,hints)
        arms = {a:{q:d['by'][f'{p}/{a}/{q}'] for q in PHASES} for a in ARMS}
        for a,rows in arms.items():
            base = arms['fifth' if a == 'restore5' else 'none']
            require(sum(r['n'] for r in rows.values()) == n,p)
            for q,row in rows.items():
                k = f'{p}/{a}/{q}'
                ref = prev['split'][f'{p}/block_code/retain/q{q}']
                first = subsets(row,ref,k)
                if a == 'none':
                    starts += first
                v = base[q]
                require(row.get('t',0) == v.get('t',0),k)
                diff = row['diff']
                # Disjoint subsets: transitions and other requests.
                delta = row['e']-v['e']
                change = row.get('te',0)-v.get('te',0)
                require(abs(change)+abs(delta-change) <= diff <= row['e']+v['e'],k)
                if a in ('none','blind','flagged'):
                    require(diff == 0 and row == v,k)
                if p == R6 and a in old['seal']['channels']:
                    previous = old['by'][f'{a}/intact/q{q}']
                    require(numbers(row,'n h e t th te') ==
                            numbers(previous,'n h e transitions th te'), (k,'469'))
                sums[a].update(row)
                phases[a,q].update(row)
            transitions = Counter()
            for q in origins[p]:
                k = f'{p}/{a}/{q}'
                x = d['into1'][k]
                size(x,'n h e',k)
                require(x['h']+x['e'] == x['n'] == d['into1'][f'{p}/none/{q}']['n'] > 0,k)
                transitions.update(x)
                incoming[a][q] += x['e']
                if q != '2' and a in COMPARE+['oracle']:
                    control = 'fifth' if a == 'restore5' else 'none'
                    require(x == d['into1'][f'{p}/{control}/{q}'],k)
            require(numbers(transitions,'n h e') == numbers(rows['1'],'t th te'),(p,a))
            if a in COMPARE:
                pairs[a].update(sessions(d,p,a,rows,base))
        r,b = arms['restore'],arms['none']
        require((r['1']['t'],b['1']['te'],r['1']['te'],r['0']['e']-b['0']['e']) ==
                (t,before,after,cost), (p,'transfer'))
    total = sum(map(Counter,d['counts'].values()),Counter())
    require(numbers(total,'sessions assigned unassigned votes peer dropped') ==
            (324,231656,2650,69375,12812,13747),'input totals')
    require(total['sessions'] == seal['blocks'] and
            starts == total['assigned']-prev['seal']['control']['prior_code'] == 594,'first in lane')
    return sums,hints,pairs,incoming,phases


def conclusions(sums,hints,pairs,incoming,phases):
    # Errors, transition errors, q1 transition errors, q0 errors, differing masks.
    for a,expected in zip(ARMS,[
            (878,53,41,716,455),(956,61,49,778,375),(1261,79,67,1026,0),
            (954,58,46,779,4),(1251,66,54,1031,20),(1261,79,67,1026,0),
            (1261,79,67,1026,0),(2837,77,60,2606,1598),(1217,55,43,1017,90)],strict=True):
        x = sums[a]
        require((x['n'],x['t'],phases[a,'1']['t'],phases[a,'0']['n']) ==
                (231656,3464,1167,152064),a)
        require((x['e'],x['te'],phases[a,'1']['te'],phases[a,'0']['e'],x['diff']) == expected,a)
    require(incoming['none'] == Counter({'2':41,'3':7,'4':16,'5':3}) and
            incoming['restore'] == Counter({'2':28,'3':7,'4':16,'5':3}),'source of improvement')
    for a,expected in [('restore',(13,2,15,13,0,15,5)),('restore5',(3,1,4,3,0,3,1)),
                       ('silent',(0,226,227,7,0,11,1587))]:
        require(numbers(pairs[a],'delta/-1 delta/1 changed q1/-1 q1/1 removed added') == expected,a)
    for a,expected in [('restore',(28,28,24)),('blind',(4,4,0)),('flagged',(0,0,0)),
                       ('silent',(2872,1029,8))]:
        x = hints[a]
        actual = tuple(sum(v for k,v in x.items() if k.startswith(code+'/')) for code in CODES)
        require(actual == (39587,16517,42),a)
        given = sum(v for k,v in x.items() if not k.endswith('/None'))
        correct = sum(x[c+'/'+c] for c in CODES)
        require((given,correct,x['409/409']) == expected,a)
    require(hints['silent']['200/409']+hints['silent']['401/409'] == 1843,'unreported loss')
    require(sums['silent']['e']-sums['none']['e'] == 1576,'silent cost')


def negative_checks(d, prev, old):
    edits = [('counts',R6,{'unassigned':-1}),
             ('by',R6+'/full/1',{'h':-1,'e':1}),
             ('into1',R6+'/restore/2',{'h':-1,'e':1}),
             ('openings',R6+'/restore',{'409/409':-1,'409/None':1}),
             ('openings',R6+'/silent',{'200/409':-1,'200/None':1}),
             ('session',R6+'/restore',{'delta/-1':-1,'delta/0':1}),
             ('session',R6+'/silent',{'added':1}),
             ('by','r05/test/restore/0',{'e':-1,'h':1})]
    for section,key,change in edits:
        bad = deepcopy(d)
        for k,v in change.items():
            bad[section][key][k] += v
        try:
            conclusions(*validate(bad,prev,old))
        except ValueError:
            continue
        raise ValueError(('accepted alteration',section,key))
    return len(edits)


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    d = source('470',REV,'checks',('capture467.py','capture462b.py',
                                   '@phase_handoff469.py','@phase_pending467b.py'))
    prev = reference('462c','9052c56d5da6cfb6452596ea28cef83755848301ee1e48c5362d597021dd542f')
    old = reference('469','f1b09877f07a04afaf0c7c01bc77a2ebc986d9e5b44dd589e43b2703a2a9ba47')
    conclusions(*validate(d,prev,old))
    rejects = negative_checks(d,prev,old)
    require(digest(d) == 'fd96ffc0ec1911a45f36e1e23bf2eb61561b078d271812b6d869b30aa06de866','470 saved aggregate')
    print('470 verified against 462c and 469. 324 sessions, 231656 assigned, 2650 unassigned.')
    print('R06 q1 transition E 44 -> 36 of 870, q0 E 747 -> 750. No-regression criterion failed.')
    print('13 sessions improved, 2 worsened. Hints 28 correct of 28 given for 56146 openings.')
    print('Silent loss 1843 wrong hints, +1576 errors.',rejects,'altered aggregates rejected.')


if __name__ == '__main__':
    main()
