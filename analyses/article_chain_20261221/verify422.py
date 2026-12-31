"""Recount archived aggregate evidence for 422. Does not import or run Lab02.

The original raw envelopes, generation histories and clocks are not present.
The checks below concern arithmetic and necessary relationships only.
"""
import json
from itertools import product
from pathlib import Path
from random import Random


ROOT = Path(__file__).parent
MODES = ('', '_loss')
KINDS = ('direct', 'poll', 'union')
LAGS = (0, 30, 250)
PHASES = tuple(f'q{i}' for i in range(6))
SCHEMA = {
    'delivery': 'n routine late',
    'audit': ('hidden proved unproved hidden_409 hidden_0 false_proof decisive decisive_proved '
              'decisive_unproved full blind loss blind_loss pauses flags'),
    'audit422': ('jobs empty calls early_after_seal samples stale direct poll covered '
                 'covered_direct covered_poll without_done uncovered mismatches'),
    'routine': 'n excluded exact twin_excluded altered',
    'received': 'n first pre_arrival before_handler after_reply',
    'stops': 'n paired no_request censored peer_future',
    'idle': ('n acquired own absolute relative strict before_start later_peer overlap '
             'initial_unknown reused'),
    'phase': ('n missing early exact excluded possible own common absolute relative strict '
              'possible_strict timely_excluded'),
    'delta': 'n gained lost newly_timely_excluded local_gain',
    'first_call': 'n first paired before_arrival',
}
KEYS = {key: key for key in ('delivery', 'audit', 'stops')}
KEYS.update({f'audit422/{side}': 'audit422' for side in ('0', '1')})
KEYS.update({f'received/{side}': 'received' for side in ('ordinary', 'episode')})
KEYS.update({'routine/cautious' + mode: 'routine' for mode in MODES})
KEYS.update({f'idle/{kind}/{lag}': 'idle' for kind, lag in product(KINDS, LAGS)})
for prefix, mode, q in product(('server', 'receiver', 'delta', 'first_call'), MODES, PHASES):
    KEYS[f'{prefix}{mode}/{q}'] = 'phase' if prefix in ('server', 'receiver') else prefix


def check(ok, *message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs), 'duplicate JSON key')
    return result


def read(name):
    return json.loads((ROOT / name).read_bytes(), object_pairs_hook=unique)


def nonnegative(values):
    return all(type(x) is int and x >= 0 for x in values)


def schema(rows):
    check(rows and rows.keys() <= KEYS.keys(), 'row keys', rows.keys() - KEYS.keys())
    for key, row in rows.items():
        check(row.keys() == set(SCHEMA[KEYS[key]].split()) and nonnegative(row.values()), key)
        if 'n' in row:
            check(0 < row['n'] == max(row.values()), 'count bounds', key)


def registration(rows):
    for side in ('0', '1'):
        a = rows['audit422/' + side]
        check(a['direct'] == a['jobs'] == a['samples'] - a['poll'], 'per-generation probes')
        check(a['covered'] == a['covered_poll'] + a['covered_direct']
              and a['covered_poll'] <= a['poll']
              and a['covered_direct'] + a['stale'] <= a['direct'], 'covered generations')
        check(a['uncovered'] == a['mismatches'] == 0, 'coverage or audit failure')
        check(a['without_done'] <= a['covered'] and (a['empty'] or not a['without_done']),
              'missing server record')
        check(max(a['empty'], a['early_after_seal']) <= a['jobs'] <= a['calls'] + a['empty'],
              'jobs and returns')
    a = rows['audit']
    check(a['flags'] == 4 * a['pauses'] and a['blind'] == a['full'], 'pause audit')
    check(a['hidden'] == a['proved'] + a['unproved'] and a['false_proof'] == 0
          and a['hidden_409'] + a['hidden_0'] <= a['unproved'], 'witness')
    check(a['decisive'] == a['decisive_proved'] + a['decisive_unproved']
          and a['decisive_proved'] <= a['proved']
          and a['decisive_unproved'] <= a['unproved'], 'decisive')
    check(rows['delivery']['n'] <= a['pauses'], 'pause delivery')
    ordinary, episode = (rows['received/' + x] for x in ('ordinary', 'episode'))
    check(ordinary['n'] + episode['n'] <= rows['audit422/1']['calls'], 'received within horizon')
    for r in (ordinary, episode):
        check(r['pre_arrival'] <= r['first'] <= r['before_handler'] <= r['n'] - r['after_reply'],
              'publication order')
    for mode in MODES:
        r = rows['routine/cautious' + mode]
        check(r['n'] == ordinary['n'] and r['excluded'] == r['twin_excluded']
              and r['exact'] + r['excluded'] <= r['n'], 'routine denominator', mode)


def phase(r):
    check(r['strict'] <= r['own'] <= r['exact'] <= r['n'] - r['excluded'] - r['missing'],
          'exact outcomes')
    check(r['strict'] <= r['possible_strict'] <= min(r['possible'], r['common']),
          'strict opportunity')
    check(r['own'] - r['strict'] <= r['possible'] - r['possible_strict']
          and r['early'] <= r['possible'] <= r['n'] - r['missing'], 'intersections')
    check(r['timely_excluded'] <= r['excluded'] and
          r['timely_excluded'] + r['own'] <= r['possible'], 'exclusion')
    check(r['strict'] <= min(r['absolute'], r['relative']) and
          r['absolute'] + r['relative'] - r['strict'] <= min(r['own'], r['common']),
          'control clocks')


def paired(rows):
    invariant = ('n', 'missing', 'exact', 'excluded', 'early', 'common')
    for q in PHASES:
        samples = set()
        for mode in MODES:
            key = mode + '/' + q
            x, y, d, first = (rows.get(k + key) for k in ('server', 'receiver', 'delta', 'first_call'))
            if x is None:
                check(y is d is first is None, 'orphan phase', key)
                samples.add(None)
                continue
            phase(x)
            phase(y)
            samples.add((x['n'], x['common']))
            check(x['n'] == d['n'] and all(x[k] == y[k] for k in invariant), 'same answers', key)
            check(all(y[k] >= x[k] for k in x), 'earlier delivery lost successes', key)
            check(d['lost'] == 0 and y['strict'] - x['strict'] == d['gained']
                  and y['own'] - x['own'] == d['local_gain']
                  and y['timely_excluded'] - x['timely_excluded'] == d['newly_timely_excluded'],
                  'paired gain', key)
            calls = x['n'] - x['missing'] - x['early']
            check((first is None) == (calls == 0), 'first-call presence', key)
            if first:
                check(first['n'] == calls and first['before_arrival'] <= first['first']
                      and first['paired'] <= x['common'] <= first['paired'] + x['early'],
                      'first-call denominator', key)
            faster = first['first'] if first else 0
            check(d['gained'] <= (first['paired'] if first else 0)
                  and d['newly_timely_excluded'] + max(d['gained'], d['local_gain']) <= faster
                  and max(y[k] - x[k] for k in y) <= faster, 'gain requires faster delivery', key)
        check(len(samples) == 1, 'loss changed sample', q)
    for mode in MODES:
        calls = [rows['first_call' + mode + '/' + q] for q in PHASES
                 if 'first_call' + mode + '/' + q in rows]
        for field, stamp in (('n', 'n'), ('first', 'first'), ('before_arrival', 'pre_arrival')):
            check(sum(r[field] for r in calls) <= rows['received/episode'][stamp], 'delivery subset')


def idle(rows):
    stops = rows.get('stops')
    if not stops:
        check('receiver/q0' not in rows and not any(k.startswith('idle/') for k in rows),
              'orphan stops')
        return
    for mode in MODES:
        q = rows['receiver' + mode + '/q0']
        check(stops['n'] == q['n'] and stops['paired'] == q['common']
              and q['missing'] <= stops['no_request'] <= q['missing'] + q['early'], 'stop composition')
    check(stops['paired'] + stops['no_request'] <= stops['n'], 'paired requires request')
    audit = rows['audit422/1']
    check(stops['n'] < audit['jobs'], 'one peer excluded from stops')
    for kind in KINDS:
        prior = None
        for lag in LAGS:
            r = rows[f'idle/{kind}/{lag}']
            check(r['n'] == stops['n'] and r['before_start'] == 0, 'premature idle', kind, lag)
            check(r['acquired'] + r['initial_unknown'] + r['reused'] <= r['n']
                  and r['own'] <= r['acquired'], 'expiry', kind, lag)
            check(r['strict'] <= min(r['absolute'], r['relative']) and
                  r['absolute'] + r['relative'] - r['strict'] <= min(r['own'], stops['paired']),
                  'strict idle', kind, lag)
            # Timely idle precedes the next sent request, satisfying relative timing
            # automatically whenever the control has a corresponding request.
            check(r['strict'] == r['absolute'] and
                  r['own'] - r['relative'] <= stops['n'] - stops['paired'], 'paired idle')
            check(r['later_peer'] <= min(r['own'], stops['peer_future'])
                  and r['overlap'] <= r['own'], 'peer accounting')
            if prior:
                check(prior['initial_unknown'] == r['initial_unknown'] and
                      all(r[k] <= prior[k] for k in
                          ('acquired', 'own', 'absolute', 'relative', 'strict', 'later_peer')),
                      'delayed idle', kind, lag)
            else:
                check(r['reused'] == 0, 'stale original probe', kind)
                if kind != 'union':
                    check(r['n'] - r['initial_unknown'] <= audit['covered_' + kind],
                          'positive probe missing', kind)
            if lag == 250:
                check(r['own'] == 0, 'strictly before 250 ms required', kind)
            prior = r
    for lag in LAGS:
        a, b, union = (rows[f'idle/{kind}/{lag}'] for kind in KINDS)
        for field in ('acquired', 'own', 'absolute', 'relative', 'strict', 'later_peer'):
            check(max(a[field], b[field]) <= union[field] <= a[field] + b[field],
                  'first positive probe', lag, field)
        check(max(0, a['initial_unknown'] + b['initial_unknown'] - stops['n'])
              <= union['initial_unknown'] <= min(a['initial_unknown'], b['initial_unknown']),
              'missing both channels')


def distributions(ns, rows):
    check(ns.keys() == {'delivery/ordinary', 'delivery/episode', 'stop/direct', 'stop/poll',
                        'stop/union'}, 'delay groups')
    for key, r in ns.items():
        check(r.keys() == {'n', 'low', 'median2', 'p95', 'high'} and nonnegative(r.values())
              and 2*r['low'] <= r['median2'] <= 2*r['p95'] <= 2*r['high'], 'quantile order', key)
        if key.startswith('delivery/'):
            check(r['n'] == rows[key.replace('delivery/', 'received/')]['n'], 'publication sample')
        else:
            at = rows['idle/' + key.split('/')[1] + '/0']
            check(at['acquired'] <= r['n'] <= at['n'] - at['initial_unknown'], 'stop delay sample')
            check(r['low'] < 250_000_000 or not at['own'], 'local delay bound')
    check(max(ns['stop/direct']['n'], ns['stop/poll']['n']) <= ns['stop/union']['n']
          <= ns['stop/direct']['n'] + ns['stop/poll']['n'], 'combined sample')
    check(ns['stop/union']['low'] == min(ns['stop/direct']['low'], ns['stop/poll']['low']),
          'first stop receipt')


def aggregate(doc, seal, calibration):
    check(doc.keys() == {'seal', 'blocks', 'totals', 'ns'}, 'document schema')
    check(doc['seal'] == seal and seal['calibration'] == calibration, 'seal or calibration')
    schedule = list(product(range(2), range(2), (3, 5), range(2)))
    Random(422).shuffle(schedule)
    blocks, totals = doc['blocks'], doc['totals']
    check(len(blocks) == seal['blocks'] == len(schedule), 'block count')
    parts = {k: [] for k in ('all', 'static', 'mutated', 'fast', 'slow')}
    check(parts.keys() == totals.keys(), 'partitions')
    for block, expected in zip(blocks, schedule, strict=True):
        check(block.keys() == {'pace', 'dwell', 'level', 'change', 'counts'}, 'block fields')
        design = tuple(block[k] for k in ('pace', 'dwell', 'level', 'change'))
        check(nonnegative(design) and design == expected, 'shuffled design', expected)
        rows = block['counts']
        schema(rows)
        registration(rows)
        paired(rows)
        idle(rows)
        for g in ('all', ('static', 'mutated')[design[3]], ('fast', 'slow')[design[0]]):
            parts[g].append(rows)
    for group, subset in parts.items():
        rows = totals[group]
        schema(rows)
        check(set().union(*subset) == rows.keys(), 'partition keys', group)
        for k, row in rows.items():
            for f, value in row.items():
                check(value == sum(r[k][f] for r in subset if k in r), 'sum', group, k, f)
    distributions(doc['ns'], totals['all'])
    return parts


def phase_pass(r):
    return bool(r and r['n'] and 5*r['strict'] >= 4*r['n'] and 20*r['excluded'] <= r['n'])


def invalid_credit(blocks, arm, kind, lag):
    """Bounds on new hits if IDLE is incorrectly admitted alongside strict q0.

    Both strict hit types require a common reference. Marginals alone do not
    generally identify their overlap. A zero baseline yields the exact increase.
    """
    low = high = 0
    for rows in blocks:
        if 'stops' not in rows:
            continue
        prior = rows[f'{arm}/q0']['strict']
        extra = rows[f'idle/{kind}/{lag}']['strict']
        low += max(0, extra - prior)
        high += min(extra, rows['stops']['paired'] - prior)
    return low, high


def summarize(totals, parts):
    rows = totals['all']
    for mode in MODES:
        prefix = 'receiver' + mode
        for arm in ('server' + mode, prefix):
            passed = {g: [q for q in PHASES if phase_pass(table.get(f'{arm}/{q}'))]
                      for g, table in totals.items()}
            print(arm, 'phases meeting 80/5', passed)
        delta = [rows[f'delta{mode}/{q}'] for q in PHASES]
        keep = delta[1]['gained'] > 0 and not any(r['lost'] for r in delta)
        print(prefix, 'q1 gains', delta[1]['gained'], 'no exclusions added, delivery test', keep,
              'newly timely exclusions', sum(r['newly_timely_excluded'] for r in delta))
    for kind in KINDS:
        baseline = rows[f'idle/{kind}/0']
        check_idle = 5 * baseline['own'] >= 4 * baseline['n']
        print(kind, 'IDLE only', baseline['own'], '/', baseline['n'], 'strict', baseline['strict'],
              'local 80% with audit checks', check_idle)
    print('Hypothetical error only. NO IDLE CREDIT in the phase scores above.')
    for mode in MODES:
        arm = 'receiver' + mode
        q0 = rows[f'{arm}/q0']
        total = sum(rows[f'{arm}/{q}']['strict'] for q in PHASES)
        denom = sum(rows[f'{arm}/{q}']['n'] for q in PHASES)
        for kind in KINDS:
            lo, hi = invalid_credit(parts['all'], arm, kind, 0)
            print(arm, kind, 'invalid increase', (lo, hi), 'strict q0 baseline', q0['strict'], '/',
                  q0['n'], 'actual total', total, '/', denom, 'wrong total', (total + lo, total + hi))


def limits(blocks):
    """Post-hoc attribution. Never convert unmatched controls into hits."""
    for name in ('receiver', 'receiver_loss'):
        for q in PHASES:
            key = name+'/'+q
            total = need_control = lower = upper = 0
            for b in blocks:
                if key not in b['counts']:
                    continue
                r = b['counts'][key]
                n,h,own,c = (r[z] for z in ('n','strict','own','common'))
                total += n
                need_control += c
                lower += max(0,own+c-n-h)
                upper += min(own,c)-h
            check(0<=lower<=upper, key)
            print(name, q, 'required', (4*total+4)//5, 'matched', need_control,
                  'local but slow against matched control', (lower,upper))


def verify():
    doc = read('results422.json')
    seal = read('seal422.json')
    check(seal.keys() == {'program', 'observations', 'blocks', 'calibration', 'version'}
          and seal['program'] == 'b751b251bfdcc8d4f4025eefb17dd13757ab3709'
          and seal['observations'] == '406d127f9d956b534937623ca169bb2a855e0ca7c7e94eeabbb84baa2d14bc03'
          and seal['version'] == '3.12.10', 'different measurement')
    parts = aggregate(doc, seal, read('seal369.json')['tables'])
    summarize(doc['totals'], parts)
    limits(doc['blocks'])


if __name__ == '__main__':
    verify()
