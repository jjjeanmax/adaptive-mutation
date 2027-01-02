"""490B. Offline role symmetry, deadline bounds and paired transitions.

Only saved JSON. No runtime, labels, fitting, clocks or experiment imports.
Totals cannot reconstruct individual reads or verify raw timestamp hashes.
"""
from collections import Counter
from itertools import product
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
BOUNDARY = ('seen', 'lost')
PATTERN = ('regular', 'series')
ROLE = ('routine', 'compare')
RULE = ('joint', 'profile', 'simple')
LEVELS = ('own', 'matched', 'strict')
MOVES = ('h', 'e', 'own_h', 'own_e', 'strict_h', 'strict_e')
FIELDS = {'n', 'h', 'e', 'uncertain'} | {k+s for k in LEVELS for s in ('', '_h', '_e')}
CHANGE = {'n'} | {k+s for k in MOVES for s in ('_added', '_removed')}
WINDOW = {'first': 32, 'all': 128, 'rest': 96}


def check(condition, where):
    if not condition:
        raise ValueError(where)


def load(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def rows(table, parts, fields):
    def get(window):
        key = '/'.join((*parts[:-1], window, parts[-1]))
        r = table[key]
        check(set(r) == fields and all(type(x) is int and x >= 0 for x in r.values()), key)
        return Counter(r)
    first, total = get('first'), get('all')
    check(first <= total, parts)
    return dict(first=first, all=total, rest=total-first)


def less(a, b):
    """Bounds on the number x < y from paired samples with marginal ranks."""
    n = max(a)
    low, high = 0, n
    for i, j in product(a, b):
        if a[i] < b[j]:
            low = max(low, i-j+1)
        else:
            high = min(high, n-(j-i+1))
    return low, high


def clocks(table, p, window, n, r):
    raw = table['/'.join((*p, window))]
    ranks = ((n+1)//2, (95*n+99)//100, n)
    check(set(raw) == {'issue','read','control','job_issue','job_read','job_control'}, p)
    for x in raw.values():
        check(len(x) == 3 and all(type(i) is int and i >= 0 for i in x) and x == sorted(x), p)
    for col in ('issue','read','control'):
        check(all(a <= b for a,b in zip(raw[col],raw['job_'+col])), (p, col))
    q = {k:dict(zip(ranks, v)) for k,v in raw.items()}
    # A and B have identical within-job and within-request order on each event.
    l1, u1 = less(q['issue'], q['read'])
    l2, u2 = less(q['job_issue'], q['job_read'])
    l3, u3 = less(q['issue'], {i:250000000 for i in ranks})
    # Intersect the interval for own, then each additional control separately.
    check(max(l1,l2)+l3-n <= r['own'] <= min(u1,u2,u3), (p, window, 'own'))
    for src, dst, prefix in [('own','matched',''), ('matched','strict','job_')]:
        lo, hi = less(q[prefix+'issue'], q[prefix+'control'])
        check(r[src]+lo-n <= r[dst] <= min(r[src], hi), (p, window, dst))


def per_role(r, n, unit, where):
    check(r['n'] == n == r['h']+r['e']+r['uncertain'], where)
    check(all(r[k] % unit == 0 for k in ('h', 'e', 'uncertain')), where)
    before = r['h'], r['e'], r['uncertain']
    for k in LEVELS:
        h, e = r[k+'_h'], r[k+'_e']
        now = h, e, r[k]-h-e
        check(all(0 <= x <= y for x,y in zip(now, before)), (where, k))
        before = now


def paired(r, x, y, unit, where):
    check(r['n'] == x['n'] == y['n'], where)
    for k in MOVES:
        add, remove = r[k+'_added'], r[k+'_removed']
        check(y[k]-add == x[k]-remove >= 0 and x[k]+add <= r['n'], (where, k))
        if k in ('h', 'e'):
            check(add % unit == remove % unit == 0, (where, k))
            if where[0] == 'pattern' and where[-1] == 'first':
                check(add == remove == 0, (where, k))
    if where[0] == 'method':
        for k in ('h','e'):
            for s in ('_added','_removed'):
                check(r['strict_'+k+s] <= r['own_'+k+s] <= r[k+s], (where,k,s))


def verify(d):
    seal = load('seal490b')
    check(d['seal'] == seal and seal['blocks'] == 256 and tuple(seal['methods']) == RULE
          and seal['training'] == load('seal489a')['training'], 'training')
    # 8 blocks x 32 cases, two executions of two assignments; 4 or 10 reads each.
    check(d['jobs'] == dict(pairs=256, assignments=1024, receipts=7168, active_first=128), 'jobs')
    check((len(d['totals']),len(d['paired']),len(d['durations_ns'])) == (48,80,16), 'dimensions')
    data = {k: rows(d['totals'], k, FIELDS) for k in product(BOUNDARY, PATTERN, ROLE, RULE)}
    for b,s,g in product(BOUNDARY, PATTERN, ROLE):
        # With reset there is a single history per position, without it two.
        unit = 32 if b == 'seen' else 16
        for w,n in WINDOW.items():
            joint, profile, direct = group = [data[b,s,g,m][w] for m in RULE]
            for m,r in zip(RULE,group):
                per_role(r, n, unit, (b,s,g,m,w))
                check(all(r[k] == joint[k] for k in LEVELS), (b,s,g,m,w))
            if w != 'rest':
                clocks(d['durations_ns'], (b,s,g), w, n, joint)
            # Profile can narrow ambiguous masks only. Both clocks are shared.
            for k in ('h','e'):
                diffs = [profile[p+k]-joint[p+k] for p in ('','own_','matched_','strict_')]
                check(diffs == sorted(diffs, reverse=True) and diffs[-1] >= 0, (b,s,g,k,w))
    for b,s,m in product(BOUNDARY,PATTERN,RULE):
        for w in WINDOW:
            a, z = [data[b,s,g,m][w] for g in ROLE]
            # An exact singleton for one role excludes the other on the paired
            # identical sequence. Apply this only before timing selection.
            check(a['h'] <= z['e'] and z['h'] <= a['e'], (b,s,m,w,'role'))
    for b,g,m in product(BOUNDARY,ROLE,RULE):
        x,y = [data[b,s,g,m]['first'] for s in PATTERN]
        check(all(x[k] == y[k] for k in ('h','e','uncertain')), (b,g,m,'same GOC prefix'))
    for g in ROLE:
        for b,s,m in product(BOUNDARY, PATTERN, RULE):
            y = data[b,s,g,m]
            controls = []
            if b == 'lost':
                controls.append((('lost',s,g,m), data['seen',s,g,m],16))
            if s == 'series':
                controls.append((('pattern',b,g,m), data[b,'regular',g,m],32 if b=='seen' else 16))
            if m != 'simple':
                controls.append((('method',b,s,g,m), data[b,s,g,'simple'],32 if b=='seen' else 16))
            for path, x, unit in controls:
                changes = rows(d['paired'],path,CHANGE)
                for w, row in changes.items():
                    paired(row,x[w],y[w],unit,(*path,w))
    # Profile successes and exclusions contain the corresponding joint sets.
    # This implies monotone changes when each is compared against simple.
    for b,s,g in product(BOUNDARY,PATTERN,ROLE):
        a,z = [rows(d['paired'],('method',b,s,g,m),CHANGE) for m in RULE[:2]]
        for k,w in product(MOVES,WINDOW):
            check(z[w][k+'_added'] >= a[w][k+'_added'] and z[w][k+'_removed'] <= a[w][k+'_removed'],
                  (b,s,g,k,w))
    return data


def aggregate(data, rule, role, window, boundaries=BOUNDARY, patterns=PATTERN):
    return sum((data[b,s,role,rule][window] for b,s in product(boundaries, patterns)), Counter())


def report(data):
    print('H without timing <= E of opposite role. Bounds are per role, for untimed E.')
    for w in ('all','first'):
        n = WINDOW[w]*4
        print(w, 'N', n, 'E<=5% budget', n//20, 'H ceiling at multiplicity 16', n//20//16*16)
        for m in RULE:
            a,z = [aggregate(data,m,g,w) for g in ROLE]
            print(m, 'H0/E0 H3/E3', a['h'],a['e'],z['h'],z['e'],
                  'strict H0/E0 H3/E3', a['strict_h'],a['strict_e'],z['strict_h'],z['strict_e'])
    print('Per cell N=128, budget=6, H ceiling=0. Each identical pair has zero simultaneous singletons.')
    for b,m in product(BOUNDARY,RULE):
        a,z = [data[b,s,'routine',m]['all'] for s in PATTERN]
        print(b,m,'routine E regular to series',a['e'],z['e'],'strict E',a['strict_e'],z['strict_e'])


def main():
    d = load('results490b')
    data = verify(d)
    for row, col in [(d['totals']['seen/regular/routine/all/profile'], 'strict_h'),
                     (d['paired']['pattern/seen/routine/first/profile'], 'e_added')]:
        old = row[col]
        row[col] += 1
        try:
            verify(d)
        except ValueError:
            pass
        else:
            raise RuntimeError('missed corruption')
        finally:
            row[col] = old
    report(data)
    print('Two in-memory corruptions rejected.')


if __name__ == '__main__':
    main()
