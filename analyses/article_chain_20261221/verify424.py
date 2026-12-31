"""Verify 424 aggregate identities and the paired randomization distribution.

No estimation modules or event records are read. Transition overlap counts
can be checked against their marginals, not reconstructed from them.
"""
from collections import Counter
from itertools import product
import json
from pathlib import Path
from random import Random


ROOT = Path(__file__).parent
Q = tuple('q' + str(i) for i in range(6))
PAIRS = {'A': ('AB', 'AT'), 'T': ('TA', 'TB')}
MODES = ('', '_loss')
BREAK = {'control_end', 'route_now', 'route_before', 'status_before'}
OUTER = {'key_no_generation', 'key_no_rank', 'key_after_stop', 'key_prefix_diff',
         'key_route_diff', 'key_local_same'}
MATCH = BREAK | OUTER | {'n', 'no_request', 'common', 'break_previous_generation',
                         'common_key_mismatch'}
BOTH = {'n', 'first', 'second', 'both', 'first_only', 'second_only', 'neither'}
SCORES = BOTH | {'exact', 'own', 'missing', 'early', 'excluded', 'timely_excluded',
                 'gained', 'lost', 'new_excl'}
OPS = set('GDCXOHJR')
TIMES = ('send_ns', 'return_ns')


def check(ok, *message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), 'duplicate JSON key')
    return obj


def read(name):
    return json.loads((ROOT / name).read_bytes(), object_pairs_hook=unique)


def natural(v):
    return type(v) is int and v >= 0


def exact(deltas):
    """Convolve the two possible signs for each entire block, retaining all ties."""
    ways = Counter({0: 1})
    for d in deltas:
        shifted = Counter()
        for value, count in ways.items():
            shifted[value + d] += count
            shifted[value - d] += count
        ways = shifted
    observed = sum(deltas)
    size = 2 ** len(deltas)
    check(sum(ways.values()) == size and all(ways[-x] == ways[x] for x in ways), 'null distribution')
    tail = sum(n for x, n in ways.items() if x >= observed)
    return dict(observed=observed, assignments=size, greater_equal=tail, p=tail/size)


def timing(r, changed):
    check(r.keys() == {'kind', 'index0', 'left_n', 'right_n', 'left_late', 'right_late',
                       'previous', 'left', 'right', 'common', 'send_ns', 'return_ns',
                       'overlap_left', 'overlap_right', 'between_send', 'between_return'}, 'break schema')
    m, n, k = r['left_n'], r['right_n'], r['common']
    check(all(map(natural, (m, n, k))) and k <= min(m, n), 'prefix length')
    kind = r['kind']
    same = kind == 'equal'
    i = k if same else r['index0']
    check(natural(i) and k == i + (kind == 'status') and (r['index0'] is None) == same, 'break rank')
    if kind in ('status', 'route'):
        check(i < min(m, n), 'two calls needed')
    else:
        check(i == min(m, n) and kind == ('left_end' if m < n else 'right_end' if m > n else 'equal'),
              'truncation')
    prev = r['previous']
    check((prev is None) if not i else
          (type(prev) is list and len(prev) == 2 and prev[0] in OPS and natural(prev[1])), 'previous')
    for side, count in (('left', m), ('right', n)):
        call, flag, late = r[side], r['overlap_' + side], r[side + '_late']
        check(natural(late) and late <= min(1, count), 'late count')
        if i >= count:
            check(call is flag is None, 'absent call')
            continue
        check(call.keys() == {'generation', 'rank', 'op', 'status', 'censored'}
              and natural(call['rank']) and call['rank'] <= i
              and natural(call['generation']) and call['generation'] > 0
              and call['op'] in OPS and natural(call['status'])
              and call['censored'] is bool(late and i == count - 1), 'indexed call')
        check(type(flag) is bool and (changed or not flag), 'switch overlap')
    if kind == 'status':
        check(r['left']['op'] == r['right']['op'] and r['left']['status'] != r['right']['status'],
              'first status mismatch')
    for when, near in zip(TIMES, ('between_send', 'between_return')):
        span, flag = r[when], r[near]
        if i >= min(m, n) or (when == 'return_ns' and
                               (r['left']['censored'] or r['right']['censored'])):
            check(span is flag is None, 'unobserved time')
            continue
        check(type(flag) is bool and (changed or not flag), 'switch between calls')
        check(span.keys() == {'elapsed', 'wait', 'calls', 'residual'}
              and all(type(v) is int for v in span.values())
              and span['elapsed'] == span['wait'] + span['calls'] + span['residual'], 'timing sum')
    if r['return_ns'] is not None:
        x, y = (r[f] for f in TIMES)
        check(x['wait'] == y['wait'] and x['residual'] == y['residual'], 'call interval')


def compare_breaks(records, changed):
    check(records.keys() == {'AB', 'AT', 'TA', 'TB'}, 'directions')
    for r in records.values():
        timing(r, changed)
    for who in 'ABT':
        for stat in ('_n', '_late'):
            marginal = {r[('left', 'right')[k.index(who)] + stat]
                        for k, r in records.items() if who in k}
            check(len(marginal) == 1, 'execution lengths', who, stat)
    lengths = sorted(records[k]['common'] for k in ('AB', 'AT', 'TB'))
    check(lengths[0] == lengths[1], 'three-way common prefixes')
    x, y = records['AT'], records['TA']
    for f in ('index0', 'common', 'previous', 'between_send', 'between_return'):
        check(x[f] == y[f], 'asymmetric break', f)
    for a, b in (('left', 'right'), ('right', 'left')):
        check(x[a] == y[b] and x['overlap_' + a] == y['overlap_' + b], 'reverse break')
    for f in TIMES:
        if x[f] is not None:
            check(all(v == -y[f][t] for t, v in x[f].items()), 'signed timing', f)


def joint(r, fields):
    check(r.keys() == fields, 'joint schema')
    check(r['n'] == r['both'] + r['first_only'] + r['second_only'] + r['neither']
          and r['first'] == r['both'] + r['first_only']
          and r['second'] == r['both'] + r['second_only'], 'joint partition')


def matches(r, c, field, prefix):
    check(r.keys() == MATCH and r['n'] == c['n'] and r['common'] == c[field]
          and r['no_request'] == c['absent'], 'control margins')
    broken = r['n'] - r['common'] - r['no_request']
    check(broken == sum(r[k] for k in BREAK) == sum(r[k] for k in OUTER)
          and r['common_key_mismatch'] <= r['common']
          and r['break_previous_generation'] <= broken - r['route_now'], 'break causes')
    if prefix is not None:
        allowed = {'status': {'status_before'}, 'route': {'route_now', 'route_before'},
                   'right_end': {'control_end'}}.get(prefix['kind'], set())
        check(not any(r[k] for k in BREAK - allowed), 'incompatible cause')


def scores(r, c, base):
    joint(r, SCORES)
    check(r['n'] == c['n'] and r['missing'] <= c['absent'] <= r['missing'] + r['early'],
          'transition denominator')
    check(r['n'] - r['neither'] <= r['own'] <= r['exact'] <= r['n'] - r['excluded'] - r['missing']
          and r['early'] <= r['n'] - r['missing'] and r['timely_excluded'] <= r['excluded'],
          'local outcomes')
    check(all(r[f] <= c[f] for f in ('first', 'second', 'both')) and r['neither'] >= c['neither'],
          'strict needs control')
    check(r['both'] == base['both'] + r['gained'] - r['lost'] and r['lost'] <= base['both']
          and r['gained'] <= c['both'] - base['both'], 'joint changes')
    removed = base['excluded'] + r['new_excl'] - r['excluded']
    check(0 <= removed <= base['excluded'] and r['new_excl'] <= r['n'] - base['excluded'],
          'new exclusions')
    if r is base:
        check(not (r['gained'] or r['lost'] or r['new_excl']), 'self comparison')
    else:
        check(r['missing'] <= base['missing'] and r['early'] >= base['early'], 'earlier path')


def validate(rows, records=None):
    seen = set()
    for k, r in rows.items():
        check(all(map(natural, r.values())) and r['n'] == max(r.values()) > 0, 'count bounds', k)
    for who, names in PAIRS.items():
        margins = [k for k in rows if k.startswith('control/' + who + '/')]
        check(margins, 'missing controlled execution', who)
        for q in Q:
            ck = f'control/{who}/{q}'
            if ck not in rows:
                continue
            c = rows[ck]
            seen.add(ck)
            joint(c, BOTH | {'absent'})
            check(c['absent'] <= c['neither'], 'no request cannot have a control')
            for f, name in zip(('first', 'second'), names):
                k = f'{name}/match/{q}'
                seen.add(k)
                matches(rows[k], c, f, records[name] if records else None)
            if who == 'T':
                for mode in MODES:
                    base = rows[f'base{mode}/{q}']
                    for rule in ('base', 'effect'):
                        k = f'{rule}{mode}/{q}'
                        seen.add(k)
                        scores(rows[k], c, base)
                    extra = rows.get(f'plus/effect{mode}/{q}', {})
                    check(rows[f'effect{mode}/{q}']['gained'] <=
                          extra.get('n', 0) - extra.get('wrong', 0), 'gain without a correct signal')
        if records:
            lengths = [records[k]['common'] for k in names]
            # The shorter prefix's transitions are a subset, for every phase.
            check(all(rows[k]['both'] == rows[k]['first' if lengths[0] <= lengths[1] else 'second']
                      for k in margins), 'non-nested control prefixes')
            if lengths[0] == lengths[1]:
                check(all(rows[k]['first'] == rows[k]['second'] for k in margins), 'equal prefix')
            for pos, name in enumerate(names):
                n = records[name]['left_n']
                accepted = sum(rows[k][('first', 'second')[pos]] for k in margins)
                requested = sum(rows[k]['n'] - rows[k]['absent'] for k in margins)
                check(accepted <= lengths[pos] and requested - accepted <= n - lengths[pos],
                      'first requests vs full prefix', name)
                check(sum(rows[f'{name}/match/' + k[-2:]]['route_now'] for k in margins) <= 1,
                      'single route break', name)
    for mode in MODES:
        k = 'routine/cautious' + mode
        seen.add(k)
        r = rows[k]
        check(r.keys() == {'n', 'exact', 'excluded', 'twin_excluded', 'altered'}
              and r['n'] == rows['routine/cautious']['n'] and r['excluded'] == r['twin_excluded']
              and r['exact'] + r['excluded'] <= r['n'], 'routine denominator')
        wrong = 0
        for q in Q[3:]:
            k = f'plus/effect{mode}/{q}'
            if k in rows:
                seen.add(k)
                r = rows[k]
                check(r.keys() == {'n', 'wrong', 'routine', 'late', 'premature', 'twin_excluded'}
                      and r['routine'] + r['premature'] <= r['wrong'] and r['twin_excluded'] == r['n'],
                      'additional signal', k)
                wrong += r['wrong']
        check(sum(r['new_excl'] for k, r in rows.items() if k.startswith('effect' + mode + '/'))
              <= wrong, 'exclusion without a wrong addition')
    check(seen == rows.keys(), 'unexpected or orphan rows', rows.keys() - seen)
    # Losses AT minus losses AB, reconstructed from exclusive transition cells.
    return sum(rows[k]['first_only'] - rows[k]['second_only']
               for k in rows if k.startswith('control/A/'))


def check_design(doc, seal, calibration):
    check(doc.keys() == {'seal', 'blocks', 'totals', 'randomization'}, 'document schema')
    check(doc['seal'] == seal and seal['calibration'] == calibration, 'different seal')
    blocks, totals = doc['blocks'], doc['totals']
    schedule = list(product(range(2), range(2), (3, 5), range(2)))
    rng = Random(424)
    rng.shuffle(schedule)
    check(len(blocks) == seal['blocks'] == len(schedule), 'triple count')
    parts = {k: [] for k in ('all', 'static', 'mutated', 'short', 'long')}
    check(parts.keys() == totals.keys(), 'partitions')
    deltas = []
    for block, expected in zip(blocks, schedule, strict=True):
        check(block.keys() == {'replicate', 'dwell', 'level', 'change', 'order', 'counts',
                               'breaks', 'delta'}, 'block fields')
        design = tuple(block[k] for k in ('replicate', 'dwell', 'level', 'change'))
        check(all(map(natural, design)) and design == expected
              and block['order'] == ''.join(rng.sample('ABT', 3)), 'assignment', expected)
        compare_breaks(block['breaks'], block['change'])
        rows = block['counts']
        delta = validate(rows, block['breaks'])
        check(type(block['delta']) is int and block['delta'] == delta, 'loss difference')
        deltas.append(delta)
        for g in ('all', ('static', 'mutated')[design[3]], ('short', 'long')[design[1]]):
            parts[g].append(rows)
    for group, subset in parts.items():
        rows = totals[group]
        check(set().union(*subset) == rows.keys(), 'partition keys', group)
        validate(rows)
        for k, r in rows.items():
            for field, value in r.items():
                check(value == sum(s[k][field] for s in subset if k in s), 'sum', group, k, field)
    primary = exact(deltas)
    test = doc['randomization']
    check(all(type(test[k]) is int for k in ('observed', 'assignments', 'greater_equal'))
          and type(test['p']) is float and test == primary, 'randomization')
    return primary


def passed(r, control):
    return bool(r and 5*r[control] >= 4*r['n'] and 20*r['excluded'] <= r['n'])


def report(totals, primary):
    all_rows = totals['all']
    print('AT minus AB losses', primary, 'one-sided p <= .05',
          20 * primary['greater_equal'] <= primary['assignments'])
    for names in PAIRS.values():
        for name in names:
            rows = [r for k, r in all_rows.items() if k.startswith(name + '/match/')]
            count = sum(r['n'] for r in rows)
            losses = count - sum(r['common'] for r in rows)
            print(name, 'loss', losses, '/', count, 'with request',
                  losses - sum(r['no_request'] for r in rows))
    for mode in MODES:
        for rule in ('base', 'effect'):
            tag = rule + mode
            series = [all_rows[f'{tag}/{q}'] for q in Q]
            print(tag, 'n, A, B, both, A only, B only, neither',
                  [sum(r[f] for r in series) for f in
                   ('n', 'first', 'second', 'both', 'first_only', 'second_only', 'neither')])
            for control in ('first', 'both'):
                print(tag, control, '80/5', {group: [q for q in Q if passed(rows.get(f'{tag}/{q}'), control)]
                                            for group, rows in totals.items()})
        for q in Q:
            r = all_rows[f'effect{mode}/{q}']
            old = all_rows[f'base{mode}/{q}']
            print('effect' + mode, q, 'joint gained, lost, new exclusions, net exclusion change',
                  (r['gained'], r['lost'], r['new_excl'], r['excluded'] - old['excluded']),
                  'replicated', r['gained'] > 0 and not r['lost'] and r['excluded'] <= old['excluded'])


def verify():
    doc, seal = read('results424.json'), read('seal424.json')
    check(seal.keys() == {'program', 'observations', 'blocks', 'calibration', 'version'}
          and seal['program'] == 'a04b76cd80ea1c1bc03add2c75c5773d1b4efc5d'
          and seal['version'].startswith('3.12.')
          and type(seal['observations']) is str and len(seal['observations']) == 64
          and all(ch in '0123456789abcdef' for ch in seal['observations']), 'different measurement')
    primary = check_design(doc, seal, read('seal369.json')['tables'])
    report(doc['totals'], primary)


if __name__ == '__main__':
    verify()
