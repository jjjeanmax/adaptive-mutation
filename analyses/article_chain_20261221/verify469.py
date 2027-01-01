"""Audit 469 by counting identities on local aggregates and earlier R06 totals.

No model execution or archive access. The seal commits to RAM-only histories.
Aggregate checks cannot reconstruct individual histories, times or membership.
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

REV = 'efadee0b46703a228cd323ff809d1ba7f30b5aba'
CHANNELS = ['full', 'fifth', 'none']
RULES = ['intact', 'new', 'last3', 'foreign', 'two', 'lost']
STEPS = [0, 1, 2, 4, 8]
PHASES = [f'q{i}' for i in range(6)]
OFFSETS = [f'offset{i}' for i in STEPS]
N, LINES = 168686, 396
FIXED = N - LINES * 8
BASE = {'n', 'h', 'e', 'same'}


def digest(d):
    return sha256(json.dumps(d, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def reference():
    # 462c includes the start of each line among first observations.
    # 467c gives the number of R operations independently for each phase.
    def previous(tag, fingerprint):
        x = json.loads((HERE / f'results{tag}.json').read_text(encoding='utf8'))
        require(digest(x) == fingerprint, tag)
        return x

    w = previous('462c', '9052c56d5da6cfb6452596ea28cef83755848301ee1e48c5362d597021dd542f')['archive']
    r = previous('467c', 'c5e5e6f84515425ac4a353b78bc565f53b7a05e714308858c7fcb5807e6ee5a5')['by']
    out = {}
    for q in PHASES:
        old = w['r06/block_code/retain/'+q]
        six = r['archive/six/'+q]
        require(old['n'] == six['n'], q)
        out[q] = old['n'], old['w'], six['requests']
    require(tuple(map(sum, zip(*out.values()))) == (N, 2535+LINES, 7619), 'R06')
    return out


def counters(row, fields, k):
    require(set(row) == fields and all(type(v) is int and v >= 0 for v in row.values()), k)


def union(rows, key, transitions=False):
    # In this archive all four single-state estimates were singletons.
    # On a union, H requires both correct. E requires both incorrect.
    n, h, e = ('transitions','th','te') if transitions else ('n','h','e')
    a, _, _, f, t, u = rows
    for row in rows:
        require(row[h]+row[e] <= row[n] == a[n], key)
        require(row[h] >= u[h] and row[e] >= u[e], (key, 'lost contains all'))
    for row in rows[:4]:
        require(row[h]+row[e] == row[n], (key, 'singleton'))
    require(t[h] <= min(a[h], f[h]) and t[e] <= min(a[e], f[e]), (key, 'two subset'))
    require(t[h]-t[e] == a[h]+f[h]-a[n], (key, 'two intersections'))
    if transitions:
        return
    for row in rows:
        same = row['same']
        require(u['same'] <= same <= a[n], (key, 'same extent'))
        # A match to the singleton intact mask is either correct for both
        # or excludes the true phase for both.
        require(max(0, a[h]+row[h]-a[n]) <= same <= min(a[h], row[h])+min(a[e], row[e]),
                (key, 'same outcomes'))
    require(a['same'] == a[n] and t['same'] == f['same'], (key, 'match intact'))
    require(t[h] <= t['same'] <= t[h]+t[e], (key, 'matching errors'))


def check_group(d, ch, group, refs):
    key = ch+'/'+group
    rows = [d['by'][f'{ch}/{rule}/{group}'] for rule in RULES]
    for row in rows:
        if group in OFFSETS:
            counters(row, BASE, key)
            require(row['n'] == FIXED, key)
            continue
        n, starts, reads = refs[group]
        counters(row, BASE | {'transitions','th','te'} | ({'reads','held'} if reads else set()), key)
        require((row['n'], row.get('reads',0)) == (n, reads), key)
        require(0 <= starts-row['transitions'] <= LINES, (key, 'line starts'))
        require(row['th'] <= row['h'] and row['te'] <= row['e'], key)
        require(row['h']+row['e']-row['th']-row['te'] <= n-row['transitions'], key)
        if group == 'q5':
            require(row['held'] == row['h'] <= reads == n, (key, 'q5 reads'))
        elif reads:
            require(row['held'] <= min(row['e'], reads), (key, 'other reads'))
    union(rows, key)
    if group in PHASES:
        union(rows, key, transitions=True)
        a, _, _, f, t, u = rows
        if 'held' in a:
            require(u['held'] <= t['held'] <= min(a['held'], f['held']), key)
            require(t['held'] >= a['held']+f['held']-a['reads'], key)
        # Current code has not been observed. Neither start-from-zero nor
        # start-from-all has any channel-specific previous observations.
        for rule, row in zip(RULES,rows):
            first = d['by'][f'full/{rule}/{group}']
            require(row['transitions'] == first['transitions'] ==
                    d['by'][f'full/intact/{group}']['transitions'], key)
            if rule in ('new','lost'):
                require(all(row[k] == first[k] for k in row if k != 'same'), (key, 'cold channels'))


def recovery(d, ch):
    def histogram(rule):
        k = ch+'/'+rule+'/all'
        x = d['recovery'][k]
        names = [f'step{step}' for step in range(1,10)]
        fields = {'n', 'unresolved', 'censored'} | set(names)
        require(set(x) <= fields, k)
        counters(x, set(x), k)
        require(x['n'] == N and sum(x.values()) == 2*N, (k, 'recovery total'))
        short = N-FIXED
        require(x['censored'] <= short and x['unresolved'] <= FIXED, k)
        cdf = [0]
        for step, field in enumerate(names, 1):
            # There are (step-1) short starts per line that cannot be
            # observed through this completion. They converged or censored.
            require(cdf[-1]+x['censored'] >= (step-1)*LINES, (k, field))
            cdf.append(cdf[-1]+x.get(field,0))
        for t in STEPS:
            row = d['by'][f'{ch}/{rule}/offset{t}']
            # At offset t only t completions have occurred. Convergence
            # implies equal masks. Equal masks need not imply convergence.
            require(cdf[t] - (short-x['censored']) <= row['same'], (k, t, 'after convergence'))
        return x, cdf

    two, t = histogram('two')
    lost, u = histogram('lost')
    require(all(i >= j for i,j in zip(t,u)), (ch, 'recovery order'))
    for field in ('censored','unresolved'):
        require(two[field] <= lost[field], (ch, field))


def validate(d, refs):
    meta = d['seal']
    require(set(d) == {'seal','lines','by','recovery'} and d['lines'] == LINES, 'sections')
    require(meta['blocks'] == 216 and meta['channels'] == CHANNELS and meta['rules'] == RULES
            and meta['steps'] == STEPS, 'design')
    require(meta['states'] == 2098 and meta['checks'] == 37*2098
            and meta['sizes'] == [1,38,317,1202,1842,1937,1940,1943], 'partition')
    by = d['by']
    require(set(by) == {'/'.join(parts) for parts in product(CHANNELS,RULES,PHASES+OFFSETS)}, 'cells')
    require(set(d['recovery']) == {f'{c}/{r}/all' for c,r in product(CHANNELS, RULES[-2:])}, 'recovery')
    totals = {}
    for ch in CHANNELS:
        for g in PHASES+OFFSETS:
            check_group(d, ch, g, refs)
        for rule in RULES:
            p = ch+'/'+rule+'/'
            z = sum((Counter(by[p+q]) for q in PHASES),Counter())
            totals[ch,rule] = z
            require(numbers(z, 'n transitions reads') == (N,2535,7619), p)
            # offset0 is a strict subsample of the all-starts first predictions.
            row = by[p+'offset0']
            require(all(0 <= z[k]-row[k] <= N-FIXED for k in BASE), (p, 'fixed subset'))
            require(z['h']+z['e']-row['h']-row['e'] <= N-FIXED, p)
            for t in STEPS:
                # Each intact offset is drawn from the uninterrupted line.
                if rule == 'intact':
                    x = by[p+'offset'+str(t)]
                    require(x['h'] <= z['h'] and x['e'] <= z['e'], p)
        # At offset 1 replaying the previous 3 starts from the same
        # history as a new observer at offset 4 shifted by three starts.
        for k in BASE:
            require(abs(by[ch+'/last3/offset1'][k]-by[ch+'/new/offset4'][k]) <= 3*LINES, ch)
        recovery(d,ch)
    return totals


def negative_checks(d, refs):
    # Preserve ordinary totals in several mutations to exercise cross-checks.
    edits = [
        ('by','full/lost/q1',dict(n=1)),
        ('by','full/lost/q0',dict(th=1)),
        ('by','full/foreign/q1',dict(transitions=-1)),
        ('by','full/two/q0',dict(e=1)),
        ('by','full/two/offset1',dict(same=-1)),
        ('by','full/lost/offset0',dict(h=116,same=116)),
        ('by','fifth/new/q1',dict(h=-1,e=1)),
        ('by','none/two/q5',dict(held=1)),
        ('recovery','full/two/all',dict(unresolved=1)),
        ('recovery','none/lost/all',dict(step1=3000,step3=-3000)),
        ('recovery','fifth/two/all',dict(step1=-8000,step9=8000)),
    ]
    for section,key,delta in edits:
        bad = deepcopy(d)
        x = bad[section][key]
        for k,v in delta.items():
            x[k] = x.get(k,0)+v
        try:
            validate(bad,refs)
        except ValueError:
            continue
        raise ValueError(('accepted altered aggregate',key,delta))
    return len(edits)


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    d = source('469',REV,'handoff',('capture467c.py','capture467.py',
                                    '@phase_pending467b.py','@phase_scope467.py'))
    refs = reference()
    totals = validate(d,refs)
    rejected = negative_checks(d,refs)
    require(digest(d) == 'f1b09877f07a04afaf0c7c01bc77a2ebc986d9e5b44dd589e43b2703a2a9ba47',
            '469 saved aggregate')
    for ch in CHANNELS:
        a,b,_,f,t,u = (totals[ch,r] for r in RULES)
        require(a['same'] == N and a['e'] < b['e'] and t['e'] < f['e'], ch)
        fifth = d['by'][ch+'/lost/offset4']
        require(5*u['h'] < 4*N and 5*fifth['h'] >= 4*FIXED and 20*fifth['e'] <= FIXED, ch)
        print(ch,'first E intact/new/foreign/two', (a['e'],b['e'],f['e'],t['e']),
              'lost fifth H/E/same',numbers(fifth, 'h e same'))
    print('469 passed, 168686 starts, 2535 changes, 165518 fixed windows,',
          rejected,'altered aggregates rejected.')


if __name__ == '__main__':
    main()
