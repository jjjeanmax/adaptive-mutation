"""Independent aggregate checks for PLAN424B, using only two local JSON files.

The seal commits to five digests, not to the result tables. Individual clocks,
version bindings and the original classifications cannot be rebuilt from sums.
"""
from collections import Counter
import json
from pathlib import Path
from random import Random


ROOT = Path(__file__).parent
SEAL = dict(program='b5938287e0fc280f8cdf5d9186aef1117bb35acc',
            observations='94e0205316559d82ed24b783dc56ccd7b8a3a9fd1fc0c54263c79ff8f0a53ddc',
            blocks=5, pairs=5938, batches=557, version='3.12.10')
ARMS = ('early', 'late', 'early_loss', 'late_loss')
Q = tuple('q' + str(i) for i in range(6))
SETS = ('r04', 'r05', 'r06')
OPS = tuple('op_' + op for op in 'GDCOHJR')
COMMON = ('all', 'diff', 'same_history', 'diff_history', 'diff_diff_history',
          *OPS, *SETS, *('diff_' + s for s in SETS))
DELTA = {'strict': ('gained', 'lost'), 'received_excl': ('new_excl', 'saved_excl')}
for _key in ('strict50', 'receiver', 'receiver50', 'delivered'):
    DELTA[_key] = (_key + '_gained', _key + '_lost')
ANY = {'excluded', 'received_excl', 'tied', 'over'}
BOTH = {'exact', 'published', 'delivered', 'received_exact', 'receiver', 'receiver50',
        'strict', 'strict50', 'own', 'start', 'accepted', 'begin', 'possible'}
FIELDS = {'n'} | BOTH | ANY | {k for pair in DELTA.values() for k in pair}


def check(ok, *message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    value = dict(pairs)
    check(len(value) == len(pairs), 'duplicate JSON key')
    return value


def read(name):
    return json.loads((ROOT / name).read_bytes(), object_pairs_hook=unique)


def natural(n):
    return type(n) is int and n >= 0


def design(size):
    """Rebuild the assignment counts without reading either archive or phases."""
    rng = Random(42405)
    pairs = Counter()
    for _ in range(size):
        x = rng.randrange(3)
        rng.randrange(2)  # first address permutation
        y = rng.randrange(3)
        rng.randrange(2)  # other address permutation
        rng.randrange(2)  # cancelled assignment
        rng.randrange(2)  # cancelled address permutation
        pairs[str(x) + str(y)] += 1
    return pairs


def partition(table, total, labels):
    labels = tuple(labels)
    check(all(sum(table[tag][key] for tag in labels) == count
              for key, count in table[total].items()), 'group sum', total, labels)


def validate(row, base, joint, same_arm):
    n = row['n']
    check(row.keys() == FIELDS and n > 0 and n == base['n']
          and all(natural(v) and v <= n for v in row.values()), 'count domain')
    check(row['published'] == row['delivered']
          and row['exact'] + row['excluded'] <= n
          and row['received_exact'] <= min(row['delivered'], row['exact'])
          and row['received_exact'] >= row['delivered'] + row['exact'] - n
          and row['received_excl'] <= row['excluded']
          and row['received_excl'] + row['received_exact'] <= n, 'classification')
    if not joint:
        check(row['received_excl'] + row['received_exact'] <= row['delivered']
              and row['excluded'] - row['received_excl'] + row['exact']
              - row['received_exact'] <= n - row['delivered'], 'undelivered decisions')
    check(row['strict50'] <= row['strict'] <= row['possible']
          and row['strict50'] <= row['receiver50'] <= row['receiver']
          and row['strict'] <= row['receiver'] <= min(row['received_exact'], n-row['tied']),
          'receiver or worker timing')
    for key in ('own', 'start', 'accepted', 'begin'):
        check(row['strict'] <= row[key] <= min(row['received_exact'], n-row['tied']),
              'control clock', key)
    check(row['own'] >= row['received_exact']-row['tied']-row['over'],
          'unexplained local losses')
    check(row['strict'] >= sum(row[k] for k in ('own', 'start', 'accepted', 'begin'))
          - 3 * row['received_exact'], 'intersection of four deadlines')
    check(row['excluded'] == base['excluded'] and row['exact'] == base['exact'],
          'classifier changed between early and late')
    for field, (gain, loss) in DELTA.items():
        check(row[field] - row[gain] == base[field] - row[loss]
              and row[gain] <= min(row[field], n-base[field])
              and row[loss] <= min(base[field], n-row[field])
              and (not same_arm or row[gain] == row[loss] == 0), 'paired change', field)


def compare(c, p):
    """For each endpoint reconstruct numbers with neither, one or both sides."""
    check(c['n'] == 2*p['n'], 'two calls per pair')
    for field in ANY | BOTH:
        both = c[field] - p[field] if field in ANY else p[field]
        one = c[field] - 2*both
        check(min(both, one, p['n']-one-both) >= 0, 'partial pair', field)
    return c['delivered'] - 2*p['delivered'], p['n'] + p['delivered'] - c['delivered']


def groups(c, p, switches):
    rates = {s: sum(k.count(s)*v for k, v in switches.items()) for s in '012'}
    changes = ['changes'+s for s in rates]
    cross = ['changes'+s for s in switches]
    dsets = ['diff_'+s for s in SETS]
    ctags = {*COMMON, *Q, 'side0', 'side1', *changes, *('diff_'+s for s in changes),
             *('diff_'+q for q in Q), *(s+'_'+q for s in SETS for q in Q if s+'_'+q != 'r04_q3')}
    ptags = {*COMMON, *cross, *('diff_'+s for s in cross),
             *('q0_'+q for q in Q), *('diff_'+q for q in Q[1:])}
    check(c.keys() == ctags and p.keys() == ptags, 'unexpected group inventory')
    for table, kinds in ((c, changes), (p, cross)):
        for labels in (SETS, OPS, kinds, ('same_history', 'diff_history')):
            partition(table, 'all', labels)
        for labels in (dsets, ['diff_'+s for s in kinds], ['diff_diff_history']):
            partition(table, 'diff', labels)
        for name in table:
            if name.startswith('diff_') and name[5:] in table:
                check(all(table[name][k] <= table[name[5:]][k] for k in FIELDS),
                      'invalid subset', name)
    for s, count in rates.items():
        check(c['changes'+s]['n'] == count, 'assignment count', s)
    for s, count in switches.items():
        check(p['changes'+s]['n'] == count, 'paired assignment count', s)
    for s in '012':
        check(c['diff_changes'+s]['n'] == sum(k.count(s)*p['diff_changes'+k]['n']
              for k in switches), 'assignment marginal', s)
    partition(c, 'all', Q)
    partition(c, 'all', ('side0', 'side1'))
    partition(c, 'diff', ['diff_'+q for q in Q])
    partition(p, 'all', ['q0_'+q for q in Q])
    partition(p, 'diff', ['diff_'+q for q in Q[1:]])
    for s in SETS:
        partition(c, s, [s+'_'+q for q in Q if s+'_'+q in c])
        check(c[s+'_q0']['n'] == c[s]['n']-p['diff_'+s]['n'], 'archive q0', s)
    for q in Q:
        partition(c, q, [s+'_'+q for s in SETS if s+'_'+q in c])
        if q != 'q0':
            check(c['diff_'+q] == c[q] and p['diff_'+q] == p['q0_'+q]
                  and c[q]['n'] == p['q0_'+q]['n'], 'nonroutine phase', q)
    check(c['diff_q0']['n'] == p['diff']['n'] and
          c['side0']['n'] == c['side1']['n'] == p['all']['n'], 'routine scope')
    for k in FIELDS:
        check(c['diff_q0'][k] <= c['side0'][k] <= c['q0'][k], 'routine marginal', k)
    compare({k: c['q0'][k] - c['diff_q0'][k] for k in FIELDS}, p['q0_q0'])
    for field in ANY | BOTH:
        x, y = c['side0'][field], c['side1'][field]
        both = x+y-p['all'][field] if field in ANY else p['all'][field]
        check(both <= min(x, y), 'joint worker marginals', field)
        for q in Q[1:]:
            if field in ANY:
                check(c[q][field] <= p['q0_'+q][field], 'pair union', q, field)
            else:
                check(c[q][field] >= p['q0_'+q][field], 'pair intersection', q, field)
    for label in COMMON:
        compare(c[label], p[label])
    return compare(c['all'], p['all'])


def verify(doc, seal):
    check(seal == SEAL == doc['seal']
          and all(natural(obj[k]) for obj in (seal, doc['seal']) for k in ('pairs','batches','blocks')),
          'different seal')
    size = seal['pairs']
    check(doc.keys() == {'calls','pairs','checks','criteria','cancelled','seal'}
          and doc['cancelled'] == size and natural(doc['cancelled'])
          and seal['batches'] == (3*size+31)//32, 'design')
    switches = design(size)
    previous = sum((int(k[0])+int(k[1]))*v for k,v in switches.items())
    ctrl = dict(assigned=3*size, cancelled=size, reads=2*size)
    stats = doc['checks']
    check(stats.keys() == {'ctrl', *ARMS} and stats['ctrl'] == ctrl
          and all(map(natural, stats['ctrl'].values())), 'control')
    for name in ('calls','pairs','criteria'):
        check(doc[name].keys() == set(ARMS), 'missing arm', name)
    report = {}
    for arm in ARMS:
        late = arm.replace('early', 'late')
        c, p = doc['calls'][arm], doc['pairs'][arm]
        check(p['all']['n'] == size, 'pair count')
        for name, table in (('calls',c), ('pairs',p)):
            ref = doc[name][late]
            check(table.keys() == ref.keys() == doc[name]['early'].keys(), 'unpaired groups')
            for tag, row in table.items():
                check(row['n'] == doc[name]['early'][tag]['n'], 'different population', tag)
                validate(row, ref[tag], name=='pairs', arm == late)
        report[arm] = groups(c, p, switches)
        exp = dict(ctrl, published=c['all']['delivered'])
        flags = {}
        for q in Q:
            row = c[q]
            flags[q] = dict(strict80=row['strict'] >= (4*row['n']+4)//5,
                            excluded5=row['excluded'] <= row['n']//20,
                            received_excl5=row['received_excl'] <= row['n']//20)
        if arm != late:
            flags.update(more_strict_pairs=p['diff']['strict'] > doc['pairs'][late]['diff']['strict'],
                         no_more_received_excl=c['all']['received_excl']
                         <= doc['calls'][late]['all']['received_excl'])
            for k, n in (('cancel',size), ('replaced',previous)):
                exp[k+'_attempts'] = n
                label = k+'_published_before_change'
                exp[label] = stats[arm][label]
                check(exp[label] <= n, 'obsolete publications')
        check(stats[arm] == exp and all(map(natural, stats[arm].values())), 'queue accounting', arm)
        check(flags == doc['criteria'][arm] and all(type(x) is bool for v in doc['criteria'][arm].values()
              for x in (v.values() if isinstance(v, dict) else [v])), 'criteria', arm)
    return report


if __name__ == '__main__':
    result = verify(read('results424b.json'), read('seal424b.json'))
    print('424B aggregate checks passed. Pairs missing one / both deliveries:', result)
