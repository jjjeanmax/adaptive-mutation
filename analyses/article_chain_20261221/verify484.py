"""Audit 484 offline against 473, 481A, 482A and 482B. No model or capture imports.

Checks aggregate identities, feasibility and frozen files. Individual task
bindings, mask equality, notice delivery and clock samples cannot be recovered
from the published margins. The two R08B clocks label the same operations.
"""
from collections import Counter
from copy import deepcopy
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import size, digest, reference
from verify481a import FP as ARCHIVE
from verify482a import DESIGN, EXTRA, FP as PREVIOUS, total
from verify482b import FP as PAIRS
from verify483 import feasible

REV = 'ab421fd32d2a878649c947631422ca865d50e159'
PROGRAM = '08e82627cd9e6d64c7dcd0e7f4033c2005300ec3'
FP = 'd5800cf74fd9958bbefed918b65c527cabd24b1144277d90eb09d548b972771b'
ORIGINS = 'bc5b89d7ef80938137169e9aa6f828d4f7d1f05ac3bc8b9b407fa4c553ea5f52'
BASE = ('phase', 'direct', 'force', 'event', 'simple')
DROPS = tuple('loss'+str(i) for i in range(5))
RULES = BASE + DROPS
REF = {'phase': ('defer', 'base'), 'direct': ('direct9', 'plain')}
MOVE = 'gain loss fixed harm'
VIEWS = ('by', 'entry', 'paired')
ARMS = ('issue', 'open', 'copy', 'null', 'feed')
Q = range(6)


def training(seal):
    require(seal['program'] == PROGRAM and seal['blocks'] == sum(x[0] for x in DESIGN.values())+12
            and seal['rules'] == list(RULES), 'seal')
    require(all(re.fullmatch('[a-f0-9]{64}', seal[k]) for k in ('clock', 'observations'))
            and seal['clock'] != seal['observations'], 'clock commitment')
    train = seal['training']
    require(numbers(train, 'phase direct') == (1016, 12909), 'state counts')
    folds = train['folds']
    require(len(folds) == 2, 'two folds')
    keys = {f'{code}/{b}' for code in (200, 401, 404, 409) for b in (0, 1)}
    # 144 training lines include 12 empty ones. Nonempty lines contribute
    # one fewer adjacent pair than operations (capture464b and 481a).
    for bank, n in zip(folds, (13502, 24434), strict=True):
        require(set(bank) == keys, 'training support')
        for k, row in bank.items():
            require(row and set(row) <= set('012345') and
                    all(type(x) is int and x > 0 for x in row.values()), k)
        require(sum(sum(row.values()) for row in bank.values()) == n-66, 'adjacent pairs')
    support = {k: set(folds[0][k]) | set(folds[1][k]) for k in keys}
    agreed = {k: next(iter(q)) for k, q in support.items() if len(q) == 1}
    require(agreed == {'404/1': '0', '404/0': '0', '409/0': '1'}, 'unanimous rules')
    require(support['409/1'] == {'0', '1'}, 'mixed training labels')
    require(train['stress'] == {'L': [1, 1, 2, 1, 1], 'C': [2, 1, 2, 2, 2]}, 'stress')


def origins(d, old, arc):
    expected = {}
    for src in DESIGN:
        for q in range(1, 6):
            row = arc['entry'][f'{src}/base/q{q}']
            n = row['n']-row.get('empty', 0)
            if q == 1:
                parts = [(int(k[-1]), x['first250'], x['h250'])
                         for k, x in old['origin'].items() if k.startswith(src+'/none/base/')]
            else:
                parts = [(q-1, n, row['h'])]
            k = f'{src}/entry/fixed/q{q}'
            require(sum(x for _, x, _ in parts) == n == arc['signal'][k]['n'], k)
            # Archive-specific observation: 409 was present on every observed
            # q2..q5 -> q1 return, never on a q0 -> q1 entry.
            count = 0
            for prev, seen, base in parts:
                conflict = seen if q == 1 and prev else 0
                count += conflict
                hit = seen if conflict else base
                expected[f'{src}/q{prev}/q{q}'] = dict(n=seen, base=base, active=conflict,
                    conflict=conflict, routine=0, event=hit, force=hit)
            require(count == arc['signal'][k]['yes'], k)
            for name in ('base', 'event', 'force'):
                h = sum(x[name] for k, x in expected.items()
                        if k.startswith(src+'/') and k.endswith(f'/q{q}'))
                r = 'phase' if name == 'base' else name
                require(h == d['entry'][f'{src}/{r}/q{q}']['h'], (src, r, q))
    require(d['origin'] == expected, 'transition origins')


def clocks(d, src, n):
    t = d['clock'][src]
    size(t, 'n open copy both null tie own nulltie ontime', src)
    a, b, both = numbers(t, 'open copy both')
    require(t['n'] == t['own'] == t['ontime'] == n, src)
    require(a+b-n <= both <= min(a, b) and both+t['tie'] <= n
            and t['null']+t['nulltie'] <= n, src)
    values = {}
    for arm in ARMS:
        k = src+'/'+arm
        v = d['timing'][k]
        require(len(v) == 5 and all(type(x) is int and x >= 0 for x in v)
                and v[0] == n and v[1:] == sorted(v[1:]), k)
        values[arm] = v[1:]
    require(values['issue'][-1] < 250_000_000 and
            all(a < b for a, b in zip(values['issue'], values['feed'], strict=True)), src)
    # All methods share one clock. Intersect each phase's feasible interval
    # for the number strictly earlier than both control reads.
    lo = hi = 0
    for q in Q:
        rows = [d['by'][f'{src}/{r}/q{q}'] for r in RULES]
        left = max(x['strict'] for x in rows)
        right = min(x['n']-x['h']+x['strict'] for x in rows)
        require(left <= right, (src, q, 'clock intersection'))
        lo += left
        hi += right
    require(lo <= both <= hi, (src, 'strict total'))


def group(d, s, src, q, refs):
    _, old, arc, mail = refs
    label = (s, src, q)
    rows = {r: d[s][f'{src}/{r}/q{q}'] for r in RULES}
    n, empty = numbers(rows['phase'], 'n empty')
    seen = n-empty
    for r, (a, b) in REF.items():
        fields = 'n empty h e'
        x = numbers(rows[r], fields)
        if s != 'paired':
            require(x == numbers(old[s][f'{src}/{a}/q{q}'], fields)
                    == numbers(arc[s][f'{src}/{b}/q{q}'], fields), (label, r))
        elif src == 'r06':
            require(x == numbers(mail[s][f'full/{b}/q{q}'], fields), (label, r))
        else:
            expected = (22 if src == 'r04' else 262) if q == 1 else d['entry'][f'{src}/{r}/q{q}']['n']
            require(n == expected and not empty, label)
    fields = 'n'+(' empty' if empty else '')+(' h e own strict '+MOVE if seen else '')
    for r, row in rows.items():
        key = (label, r)
        size(row, fields, key)
        require(numbers(row, 'n empty') == (n, empty) and n >= empty >= 0, key)
        if not seen:
            continue
        base = rows['direct' if r in ('simple', 'direct') else 'phase']
        h, e, own, strict = numbers(row, 'h e own strict')
        gains, losses, fixes, harms = numbers(row, MOVE)
        feasible(seen, numbers(base, 'h e'), (h, e), (gains, losses, fixes, harms), key)
        require(strict <= own == h and -losses <= strict-base['strict'] <= gains, key)
        require(gains == fixes and losses == harms, key)
        if r in REF:
            require(not (gains or losses), key)
        if r != 'force' or q != 0:
            require(not losses, key)
        if s != 'by':
            entry = d['entry'][f'{src}/{r}/q{q}']
            require(strict == base['strict'], (key, 'no strict gain observed'))
            if s == 'paired':
                # Both hits required, either exclusion sufficient.
                require(n <= entry['n']-entry.get('empty', 0) and h <= entry['h']
                        and strict <= entry['strict'] and n-e <= entry['n']-entry.get('empty', 0)-entry['e'], key)
            else:
                all_q = Counter(d['by'][f'{src}/{r}/q{q}'])
                all_q.subtract(row)
                require(all_q['strict'] <= all_q['h'] and all_q['strict'] >= 0
                        and min(numbers(all_q, MOVE)) >= 0 and all_q['e'] >= 0, key)
    if not seen:
        return
    event, phase = rows['event'], rows['phase']
    if s == 'paired':
        # If both sides need correction, one or two omission offsets
        # can spoil the pair. Do not impose a fourfold identity here.
        for r in DROPS:
            require(rows[r]['gain'] <= event['gain'], label)
        require(3*event['gain'] <= sum(rows[r]['gain'] for r in DROPS)
                <= 4*event['gain'], label)
    else:
        for k in ('h', 'e', 'own', 'strict', *MOVE.split()):
            require(sum(rows[r][k] for r in DROPS) == phase[k]+4*event[k], (label, k))
        for r in DROPS:
            require(phase['strict'] <= rows[r]['strict'] <= event['strict']
                    and rows[r]['gain'] <= event['gain'], (label, r))
    if s == 'entry':
        require(rows['force'] == event and rows['simple']['gain'] <=
                arc['signal'][f'{src}/entry/fixed/q{q}']['yes'], label)
    if s == 'by':
        k = f'{src}/q{q}'
        t = d['signals'][k]
        size(t, 'n conflict active routine abstain silent', k)
        p, a, u, b = numbers(t, 'conflict active routine abstain')
        fixed = arc['signal'][f'{src}/all/fixed/q{q}']
        require(n == t['n'] == t['silent']+a+u+b and p == a+b == fixed['yes']
                and p+u <= fixed['received'], k)
        require((not a or q == 1) and (not u or q == 0) and (not p or q <= 1), k)
        require(max(event['gain'], rows['simple']['gain']) <= a+u, k)
        force = rows['force']
        require(force['loss'] == (p if q == 0 else 0)
                and force['gain'] == (event['gain']+b if q == 1 else 0), k)


def transfer(d, old):
    for kind in ('order', 'time'):
        for r in BASE:
            for q in Q:
                k = f'{kind}/{r}/q{q}'
                row = d['transfer'][k]
                size(row, 'n h e', k)
                before = 'direct9' if r in ('direct', 'simple') else 'defer'
                x = old['by'][f'r08b_{kind}/{before}/q{q}']
                # The forced rule has the same total as event but moves
                # two additional q1 errors and introduces two q0 errors.
                delta = {'force': {0: -2, 1: 4}, 'event': {1: 2},
                         'simple': {1: 2}}.get(r, {}).get(q, 0)
                require(numbers(row, 'n h e') == (x['n'], x['h']+delta, x['e']-delta), k)
            require(total(d['transfer'], kind+'/'+r)['n'] == 6088, kind)


def validate(d, refs, seal):
    require(set(d) == {'seal', 'clock', 'timing', 'origin', 'signals', 'transfer', 'units', *VIEWS}
            and d['seal'] == seal, 'tables')
    training(d['seal'])
    for s, methods, sources, phases in [
            ('by', RULES, DESIGN, Q), ('entry', RULES, DESIGN, Q),
            ('paired', RULES, DESIGN, range(1, 6)),
            ('transfer', BASE, ('order', 'time'), Q)]:
        require(set(d[s]) == {f'{a}/{r}/q{q}' for a in sources for r in methods for q in phases}, s)
    require(set(d['clock']) == set(DESIGN), 'clock sources')
    for s, names in [('units', RULES), ('timing', ARMS), ('signals', [f'q{q}' for q in Q])]:
        require(set(d[s]) == {f'{src}/{r}' for src in DESIGN for r in names}, s)
    for src, (sessions, n, _, _, transitions, empty) in DESIGN.items():
        for q in Q:
            for s in VIEWS:
                if q or s != 'paired':
                    group(d, s, src, q, refs)
        for r in RULES:
            k = f'{src}/{r}'
            whole = total(d['by'], k)
            require(whole['n'] == n and numbers(total(d['entry'], k), 'n empty')
                    == (transitions, empty), k)
            u = d['units'][k]
            size(u, 'n improved worse new', k)
            good, bad, new = numbers(u, 'improved worse new')
            fixed, harm = numbers(whole, 'fixed harm')
            require(u['n'] == sessions and good+bad <= sessions and bad <= new <= min(harm, sessions)
                    and good <= fixed and bool(new) == bool(harm) and (good or fixed <= harm), k)
            if r in DROPS:
                require(good <= d['units'][src+'/event']['improved'], k)
        clocks(d, src, n)
    origins(d, refs[0], refs[2])
    transfer(d, refs[1])


def challenge(d, refs):
    edits = [[(path, 1)] for path in [
        ('seal', 'blocks'), ('seal', 'training', 'folds', 0, '409/0', '1'),
        ('seal', 'training', 'stress', 'C', 0), ('seal', 'training', 'phase'),
        ('clock', 'r06', 'n'), ('clock', 'r04', 'own'), ('clock', 'r05', 'ontime'),
        ('timing', 'r05/open', 0), ('timing', 'r04/issue', 0),
        ('origin', 'r06/q3/q1', 'base'), ('origin', 'r05/q0/q1', 'n'),
        ('origin', 'r04/q2/q1', 'active'), ('units', 'r06/event', 'new'),
        ('units', 'r05/direct', 'improved'), ('units', 'r04/phase', 'n'),
        ('signals', 'r06/q0', 'silent'), ('signals', 'r06/q1', 'conflict'),
        ('signals', 'r05/q3', 'active'), ('signals', 'r04/q4', 'routine'),
        ('transfer', 'order/direct/q0', 'h'), ('transfer', 'time/phase/q1', 'e'),
        ('transfer', 'order/event/q1', 'e'), ('transfer', 'time/simple/q5', 'n'),
        ('by', 'r04/direct/q0', 'h'), ('by', 'r05/phase/q3', 'e'),
        ('by', 'r06/simple/q1', 'harm'), ('by', 'r06/force/q0', 'gain'),
        ('by', 'r06/loss2/q0', 'strict'), ('entry', 'r04/event/q1', 'strict'),
        ('entry', 'r06/phase/q0', 'empty'), ('entry', 'r06/loss1/q2', 'empty'),
        ('entry', 'r05/force/q1', 'own'), ('entry', 'r06/event/q1', 'fixed'),
        ('paired', 'r04/event/q2', 'n'), ('paired', 'r05/phase/q3', 'own'),
        ('paired', 'r06/event/q1', 'strict'), ('paired', 'r06/direct/q5', 'n')]]
    for s, k in [('by', 'r06/loss0/q0'), ('entry', 'r06/loss2/q1')]:
        # Locally consistent change that breaks the omission partition.
        edits.append([((s, k, f), -1 if f == 'e' else 1)
                      for f in ('gain', 'fixed', 'h', 'own', 'e')])
    edits.extend([
        [(('timing', 'r04/issue', 4), 250_000_000)],
        [(('clock', 'r06', 'nulltie'), 168686)],
        [(('clock', 'r06', 'both'), -1000)],
        [(('timing', 'r05/feed', 1), 10000)],
        [(('transfer', 'time/event/q1', 'h'), 1), (('transfer', 'time/event/q1', 'e'), -1)],
        [(('by', 'r05/phase/q4'), None)], [(('paired', 'r06/loss4/q1'), None)]])
    for change in edits:
        bad = deepcopy(d)
        for path, increment in change:
            row = bad
            for key in path[:-1]:
                row = row[key]
            if increment is None:
                del row[path[-1]]
            else:
                row[path[-1]] += increment
        try:
            # Test the equations themselves, even for a changed training bank.
            validate(bad, refs, bad['seal'])
        except ValueError:
            continue
        raise ValueError(('accepted alteration', change))
    return len(edits)


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    d = source('484', REV, 'notice', extra=(*EXTRA, 'capture482a.py', 'capture467.py',
        'capture480c.py', 'capture480b.py', 'capture479d.py', 'capture475.py',
        'capture476c.py', 'r08_425b.py', '@phase_request_graph402.py'))
    refs = (reference('473', ORIGINS), reference('481a', ARCHIVE),
            reference('482a', PREVIOUS), reference('482b', PAIRS))
    validate(d, refs, d['seal'])
    n = challenge(d, refs)
    require(digest(d) == FP, '484 aggregate')
    print('484 510 outcome rows, 60 transfer rows, 25 origins,', n, 'alterations rejected.')
    print('R06 method, (n, H, E, empty, own, strict) for all, entry, pairs')
    for r in RULES:
        print(r, *(numbers(total(d[s], 'r06/'+r), 'n h e empty own strict') for s in VIEWS))


if __name__ == '__main__':
    main()
