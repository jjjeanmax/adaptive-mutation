"""Independent checks for 488A, using only the two published JSON files.

No imported experiment code. The uniform readiness in the published cells
permits reconstruction of the receipts, not of individual timestamps.
"""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import re

HERE = Path(__file__).resolve().parent
KINDS = dict(normal=(0, 1), reversed=(1, 0), both_check=(0, 0), both_index=(1, 1))
HISTORY = ('seen', 'lost', 'short')
CHANNEL = ('ready', 'missing', 'changed', 'hidden')
WAIT = ('now', 'pause')
CELLS = tuple(product(KINDS, HISTORY, CHANNEL, WAIT))
METHODS = ('open', 'copy', 'late', 'alarm', 'direct', 'phase', 'always')
CONTROLS = ('direct', 'late', 'always', 'alarm')
SIDES = ('q0', 'q3')
N = 16
LIMIT = 250_000_000
FIELDS = set('n delivered on_time bit exact e many none before own strict applied '
             'pending changed ready protected late_answer'.split())
PAIR_FIELDS = set('n useful joint collision racing both_applied useful_applied '
                  'useful_before both any_error'.split())
PAIR_FIELDS.update(f'{k}_{v}' for k in CONTROLS for v in ('gain','loss','diff','both_ready'))


def check(ok, where):
    if not ok:
        raise ValueError(where)


def overlap(n, a, b, same):
    return max(0, a+b-n) <= same <= min(a, b)


def read(name):
    return json.loads((HERE/name).read_bytes())


def theory():
    # Independent enumeration, without decoding the SQLite CASE expression.
    # Count distinct answers among inputs giving the same disclosure.
    for f, b, x, bit in product(range(2), range(8), range(8), range(2)):
        alternatives = {x} if not bit else ({b} if x == b else set(range(8)) - {b})
        outputs = {(u == b) if not f else ((u ^ b) & 1) for u in alternatives}
        check((len(outputs) == 1) == (not bit or not f or x == b), 'disclosure model')


def receipts(groups, seal):
    """Reconstruct outcomes for this specific series without consulting log entries."""
    rng, log = Random(48801), []
    together = different = 0
    schedules = {}
    for cell in CELLS:
        offsets = list(product(range(8),range(2)))
        Random('488/'+repr(cell)).shuffle(offsets)
        schedules[cell] = offsets
    for i in range(N):
        order = list(CELLS)
        rng.shuffle(order)
        for cell in order:
            kind, history, channel, _ = cell
            b = rng.randrange(8)
            delta, previous = schedules[cell][i]
            x = (b+delta) % 8
            actions = {}
            for rule in rng.sample(METHODS,len(METHODS)):
                for side in rng.sample((0,1),2):
                    key = '/'.join((*cell,rule,SIDES[side]))
                    row = groups[key]
                    check(row['applied'] in (0,N) and row['pending'] in (0,N),
                          'mixed readiness prevents receipt reconstruction')
                    f = KINDS[kind][side]
                    visible = f if channel == 'ready' else previous if channel == 'hidden' else None
                    if rule in ('copy','open') or row['pending']:
                        narrow = False
                    elif rule == 'always':
                        narrow = True
                    elif rule == 'alarm':
                        narrow = history != 'short'
                    else:
                        narrow = history == 'short' or visible != 0
                    actions[rule,side] = narrow
                    raw = int(x == b) if narrow else x
                    result = int(x == b) if not f else (x ^ b) & 1
                    if narrow and f and x != b:
                        result = None
                    log.append([len(log)+1, int(narrow), raw, result])
            for side in range(2):
                if all(groups['/'.join((*cell,k,SIDES[side]))]['applied'] for k in ('phase','direct')):
                    together += 1
                    check(actions['phase',side] == actions['direct',side], 'simultaneous action')
                different += int(actions['phase',side] != actions['direct',side])
    pair = groups['all/phase/pair']
    check(together == pair['direct_both_ready'] and different == pair['direct_diff'], 'direct')
    raw = json.dumps(log,separators=(',',':')).encode()
    check(len(log) == seal['total'] and sha256(raw).hexdigest() == seal['receipts'], 'receipts')


def cell_check(key, cell, rule, rows):
    kind, history, channel, _ = cell
    pair = rows['pair']
    left, right = (rows[s] for s in SIDES)
    check(pair['collision'] == 2, key+' coincidence')
    enabled = history != 'short'
    held = rule in ('phase', 'direct') and channel == 'changed'
    async_arm = rule in ('copy', 'alarm', 'phase', 'direct')
    for j, r in enumerate((left, right)):
        f = KINDS[kind][j]
        a = r['applied']
        check(r['changed'] == N*held and a+r['pending']+r['changed'] == N*async_arm, key)
        if rule in ('open', 'copy'):
            expected_bit = 0
        elif rule == 'always' or held:
            expected_bit = N
        elif rule == 'alarm':
            expected_bit = a*enabled
        else:
            avail = N if rule == 'late' else a
            if not enabled or channel in ('missing','changed'):
                expected_bit = avail
            elif channel == 'ready':
                expected_bit = avail*f
            else:
                # The eight previous check programs and eight parity programs
                # are crossed with all distances. Which ones ran late is unknown.
                expected_bit = r['bit']
                check(max(0,avail-8) <= expected_bit <= min(avail,8), key+' prior program')
        check(r['bit'] == expected_bit, key+' policy')
        if not f:
            check(r['delivered'] == N, key+' comparison always computable')
        else:
            check(overlap(N, r['bit'], 2, r['delivered']+r['bit']-N), key+' parity')
            if rule == 'late' and channel == 'hidden' and enabled:
                check(r['delivered'] == 9, key+' old program and coincidence')
        if rule in ('open','copy','always','direct'):
            none, many, narrow = N, 0, 0
        elif rule == 'alarm':
            none, many, narrow = N-a, a*(not enabled), r['bit']
        else:
            none = r['pending']
            many = (N-none) * (not enabled or channel in ('missing', 'changed'))
            narrow = r['bit']-many
        exact = narrow if j else N-none-many-narrow
        check((r['none'],r['many'],r['exact'],r['e']) ==
              (none,many,exact,N-none-many-exact), key+' label accounting')
        if rule == 'open':
            check(r['ready'] == 0, key+' no decision')
        if async_arm:
            check(r['ready'] <= a, key+' no late decision')
            check(max(0,r['before']+r['ready']+r['bit']-2*a) <= r['protected'] or held,
                  key+' strict pre-request application')
        if rule in ('late','always'):
            check(r['before'] == 0, key+' no preparation')
    if not KINDS[kind][1]:
        check(not pair['useful'], key+' second result always recoverable')
    elif not KINDS[kind][0]:
        check(pair['useful'] == N-right['delivered'], key+' first result always recoverable')
    else:
        check(pair['useful'] == pair['racing'] and not pair['useful_applied'],
              key+' same parity task')
    if rule in ('phase','direct','alarm'):
        check(pair['useful'] == pair['useful_applied']+pair['racing']+(N-2)*held*(kind=='normal'),
              key+' pending vs applied')
    if rule in ('phase','direct'):
        check(pair['useful'] <= rows['pair']['n']-pair['collision'], key+' collision cannot block')


def verify(doc, seal):
    check(doc['seal'] == seal and seal['blocks'] == N*len(CELLS) and
          seal['total'] == N*len(CELLS)*2*len(METHODS), 'seal')
    for k in ('observations','receipts'):
        check(re.fullmatch('[0-9a-f]{64}', seal[k]), 'invalid digest')
    g = doc['groups']
    joins = ('all', *KINDS, *HISTORY, *CHANNEL, *WAIT,
             *(f'{c}/{t}' for c,t in product(CHANNEL, WAIT)))
    blocks = tuple(f'block{i}' for i in range(N))
    cells = tuple('/'.join(c) for c in CELLS)
    tags = (*cells, *joins, *blocks)
    check(set(g) == {f'{tag}/{method}/{unit}' for tag, method, unit in
                     product(tags, METHODS, (*SIDES,'pair'))}, 'unexpected rows')
    for tag in tags:
        for rule in METHODS:
            key = f'{tag}/{rule}'
            rows = {k: g[key+'/'+k] for k in (*SIDES, 'pair')}
            n = rows['pair']['n']
            check(n == (len(CELLS) if tag in blocks else N if tag in cells else n), key+' count')
            for unit, r in rows.items():
                check(set(r) == (PAIR_FIELDS if unit == 'pair' else FIELDS), key+' schema')
                check(r['n'] == n and all(type(v) is int and 0 <= v <=
                      (2*n if k.endswith(('_diff','_both_ready')) else n)
                      for k,v in r.items()), key+' range')
                if unit == 'pair':
                    continue
                check(r['exact']+r['e']+r['many']+r['none'] == n, key+' labels')
                check(r['strict'] <= min(r['own'], r['ready']) and r['own'] <= r['exact'] and
                      r['before'] <= r['applied'] and
                      r['protected'] <= min(r['before'],r['ready'],r['bit']), key+' deadline')
                check(overlap(n, r['delivered'], n-r['late_answer'], r['on_time']), key+' timely')
            a, d, p = rows['q0'], rows['q3'], rows['pair']
            for col, field in (('exact','both'), ('strict','joint'), ('applied','both_applied')):
                check(overlap(n,a[col],d[col],p[field]), key+' '+field)
            check(overlap(n, n-a['e'], n-d['e'], n-p['any_error']), key+' error')
            check(overlap(n, a['delivered'], n-d['delivered'], p['useful']), key+' utility')
            check(p['useful_before'] <= min(d['protected'],p['useful']) and
                  p['joint'] <= p['both'] <= n-p['any_error'] and
                  p['racing']+p['useful_applied'] <= p['useful'] <= n-p['collision'] and
                  overlap(n,p['both_applied'],p['useful'],p['useful_applied']), key+' paired timing')
            for base in CONTROLS:
                b = g[f'{tag}/{base}/pair']
                win, loss = p[base+'_gain'], p[base+'_loss']
                check(p['useful']-win == b['useful']-loss and
                      0 <= win <= min(p['useful'], n-b['useful']) and
                      0 <= loss <= min(b['useful'], n-p['useful']), key+' paired changes')
                diff = p[base+'_diff']
                lo = hi = same_lo = same_hi = 0
                for side in SIDES:
                    c = g[f'{tag}/{base}/{side}']
                    x,y = rows[side]['bit'], c['bit']
                    lo += abs(x-y)
                    hi += min(x+y,2*n-x-y)
                    x,y = rows[side]['applied'], c['applied']
                    same_lo += max(0,x+y-n)
                    same_hi += min(x,y)
                same = p[base+'_both_ready']
                check(max(lo,win+loss) <= diff <= hi and (diff-lo)%2 == 0 and
                      same_lo <= same <= same_hi, key+' direct comparisons')
                if rule == base:
                    check(diff == win == loss == 0 and same == same_hi, key+' self')
                if rule == 'phase' and base == 'direct':
                    # In matched conditions equal actions at simultaneous
                    # readiness imply disagreement only on one-sided readiness.
                    check(diff <= a['applied']+d['applied']+
                          sum(g[f'{tag}/direct/{s}']['applied'] for s in SIDES)-2*same,
                          key+' direct simultaneous readiness')
            if tag in cells:
                cell_check(key, tag.split('/'), rule, rows)
    for tag in (*joins, 'blocks'):
        names = blocks if tag == 'blocks' else [k for k in cells if tag == 'all' or
                  tag in k.split('/') or tag == k.split('/',2)[-1]]
        parent = 'all' if tag == 'blocks' else tag
        for rule,unit in product(METHODS,(*SIDES,'pair')):
            suffix = '/'+rule+'/'+unit
            total = Counter()
            for k in names:
                total.update(g[k+suffix])
            check(g[parent+suffix] == dict(total), parent+suffix+' partition')
    # The seeded distance order determines how many forced successes occur
    # in each block. This uses no timing or experiment code.
    collisions = Counter()
    for c in CELLS:
        order = list(product(range(8),range(2)))
        Random('488/'+repr(c)).shuffle(order)
        collisions.update(i for i,(delta,_) in enumerate(order) if not delta)
    for i,tag in enumerate(blocks):
        for rule in METHODS:
            check(g[f'{tag}/{rule}/pair']['collision'] == collisions[i], tag+' coincidences')
    ns = doc['ns']
    check(set(ns) == {'/'.join(parts) for parts in product(WAIT,METHODS,SIDES)}, 'time keys')
    for key, times in ns.items():
        n, median, p95, maximum = times
        r = g[key]
        check(all(type(x) is int and x >= 0 for x in times) and n == r['n'] and
              median <= p95 <= maximum, key+' timing')
        for rank, value in (((n-1)//2,median), ((95*n-1)//100,p95), (n-1,maximum)):
            check((value >= LIMIT) == (rank >= n-r['late_answer']), key+' quantile')


def main():
    theory()
    doc, seal = read('results488a.json'), read('seal488a.json')
    verify(doc, seal)
    receipts(doc['groups'], seal)
    for section, key, field in (
            ('groups','normal/seen/ready/pause/always/q3','delivered'),
            ('groups','all/phase/pair','direct_diff'),
            ('groups','block0/copy/pair','collision'),
            ('ns','pause/late/q0',3)):
        row = doc[section][key]
        saved = row[field]
        row[field] = (LIMIT if saved < LIMIT else LIMIT-1) if section=='ns' else saved+1
        try:
            verify(doc, seal)
        except ValueError:
            pass
        else:
            raise AssertionError('undetected change to '+key)
        finally:
            row[field] = saved
    print('488A: reconstructed the SHA-256 of all 21,504 receipts from the design and readiness.')
    print('96 cells, outcome constraints, partitions and timing bounds verified.')
    print('Four altered summaries rejected. Individual timestamps are not in the file.')


if __name__ == '__main__':
    main()
