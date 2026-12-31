"""Verify the sealed 421 summary using only archived counts, never the estimator.

The seal identifies the original measurements. A recount of these tables cannot
recover individual transitions, their labels, their ordering, or their timing.
"""
import json
from itertools import product
from pathlib import Path
from random import Random


ROOT = Path(__file__).parent
FIELDS = ('n', 'strict', 'own', 'exact', 'excluded', 'missing', 'possible_strict',
          'early', 'timely_excluded', 'common')
RULES = ('suffix', 'lease', 'blind', 'safe', 'opening', 'both', 'closed', 'closed_only')
ARMS = tuple(rule + loss for loss in ('', '_loss') for rule in RULES)
PHASES = tuple(f'q{i}' for i in range(6))
KEYS = {f'{arm}/{q}' for arm, q in product(ARMS, PHASES)}
EXTRAS = {'absolute', 'relative', 'possible'}


def check(ok, *detail):
    if not ok:
        raise ValueError(detail)


def unique(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), 'duplicate JSON key')
    return obj


def read(name):
    return json.loads((ROOT / name).read_bytes(), object_pairs_hook=unique)


def counts(values, *context):
    check(all(type(x) is int and x >= 0 for x in values), 'invalid count', *context)


def validate(row, *context):
    counts(row, *context)
    n, strict, own, exact, excluded, missing, possible, early, timely_ex, common = row
    check(n > 0 and strict <= own <= exact <= n - excluded - missing, 'outcomes', *context)
    check(strict <= possible <= common <= n, 'paired timing', *context)
    check(own - strict <= n - possible, 'strict intersection', *context)
    check(timely_ex <= excluded and early <= n - missing, 'first reply', *context)


def timing(row, *context):
    a, r, p = (row[k] for k in ('absolute', 'relative', 'possible'))
    check(row.keys() == set(FIELDS) | EXTRAS, 'timing keys', *context)
    check(row['strict'] <= min(a, r) <= max(a, r) <= row['own'], 'clock bounds', *context)
    check(a + r - row['strict'] <= min(row['own'], row['common']), 'clock union', *context)
    check(max(row['own'] + row['timely_excluded'], row['early'], row['possible_strict'])
          <= p <= row['n'], 'local timing', *context)


def aggregate(doc, seal, calibration):
    check(doc['seal'] == seal and seal['calibration'] == calibration, 'seal or calibration')
    check(tuple(doc['fields']) == FIELDS, 'field order')
    blocks, totals = doc['blocks'], doc['totals']
    schedule = list(product(range(2), range(2), (3, 5), range(2)))
    Random(421).shuffle(schedule)
    check(len(schedule) == len(blocks) == seal['blocks'], 'block count')
    groups = {'all': [], 'static': [], 'mutated': [],
              **{f'cell{i}{j}': [] for i, j in product(range(2), repeat=2)}}
    check(totals.keys() == groups.keys(), 'partitions')
    for pos, (block, expected) in enumerate(zip(blocks, schedule, strict=True)):
        design = tuple(block[k] for k in ('pace', 'dwell', 'level', 'change'))
        counts(design, pos)
        check(design == expected, 'design', pos)
        pace, dwell, _, change = expected
        rows = block['counts']
        check(rows and rows.keys() <= KEYS, 'block keys', pos)
        for key, values in rows.items():
            check(type(values) is list and len(values) == len(FIELDS), 'row length', pos, key)
            validate(values, pos, key)
        for q in PHASES:
            samples = {(rows[f'{a}/{q}'][0], rows[f'{a}/{q}'][-1])
                       if f'{a}/{q}' in rows else None for a in ARMS}
            check(len(samples) == 1, 'sample changed between arms', pos, q)
            for loss in ('', '_loss'):
                check(rows.get('suffix' + loss + '/' + q) == rows.get('blind' + loss + '/' + q),
                      'negative control', pos, loss, q)
        for group in ('all', ('static', 'mutated')[change], f'cell{pace}{dwell}'):
            groups[group].append(rows)
    for group, parts in groups.items():
        published = totals[group]
        expected = set().union(*parts)
        check(expected == (published.keys() & KEYS if group == 'all' else published.keys()),
              'aggregate key set', group)
        for key in expected:
            result = published[key]
            timing(result, group, key)
            counts(result.values(), group, key)
            vectors = [part[key] for part in parts if key in part]
            for name, column in zip(FIELDS, zip(*vectors, strict=True), strict=True):
                check(result[name] == sum(column), 'aggregate mismatch', group, key, name)
    for key in totals['all'].keys() & KEYS:
        for field in EXTRAS:
            for parts in (('static', 'mutated'), ('cell00', 'cell01', 'cell10', 'cell11')):
                check(totals['all'][key][field] == sum(totals[g].get(key, {}).get(field, 0)
                                                       for g in parts), 'timing sum', key, field)
    return totals


def openings(rows):
    """Same early branch. The only possible change is the selected opening response."""
    for loss, q in product(('', '_loss'), PHASES):
        for early, careful, closed in (('suffix', 'opening', 'closed_only'), ('lease', 'both', 'closed')):
            key = early + loss + '/' + q
            if key not in rows:
                continue
            before = rows[key]
            old = rows.get('selected/' + key, {})
            for arm in (careful, closed):
                variant = arm + loss + '/' + q
                after = rows[variant]
                chosen = rows.get('selected/' + variant, {})
                for field in ('n', 'missing', 'early', 'common', 'possible', 'possible_strict'):
                    check(before[field] == after[field], 'opening changed timing', field, variant)
                for field in ('n', 'exact', 'excluded', 'strict'):
                    check(after[field] - before[field] == chosen.get(field, 0) - old.get(field, 0),
                          'opening outside selected cases', field, variant)
                if arm == careful:
                    check(after['excluded'] <= before['excluded'] and
                          after['exact'] <= before['exact'] and after['strict'] <= before['strict'],
                          'set widening', variant)
                elif chosen:
                    check(chosen['twin_excluded'] == chosen['n'] and
                          chosen['exact'] == (chosen['n'] if q == 'q2' else 0)
                          and chosen['excluded'] == chosen['n'] - chosen['exact'], 'closed answer', variant)


def paired(blocks, rows):
    """Reconstruct net changes. Bound each direction within each block and phase."""
    expected = set()
    for arm, loss, q2 in product(RULES, ('', '_loss'), (False, True)):
        for baseline in (('suffix', 'lease') if arm in ('both', 'closed') else ('suffix',)):
            tag = f'delta/{baseline}/{arm}{loss}' + ('/q2' if q2 else '')
            chunks = []
            for block in blocks:
                data = block['counts']
                for phase in (('q2',) if q2 else PHASES):
                    ref, test = f'{baseline}{loss}/{phase}', f'{arm}{loss}/{phase}'
                    if ref in data:
                        chunks.append((data[ref], data[test]))
            if not chunks:
                continue
            expected.add(tag)
            delta = rows[tag]
            check(delta.keys() == {'n', 'gained', 'lost', 'exact_lost', 'new_exclusion', 'removed'},
                  'paired fields', tag)
            check(delta['n'] == sum(x[0] for x, _ in chunks), 'paired size', tag)
            for field, gain, drop in (('strict', 'gained', 'lost'),
                                      ('excluded', 'new_exclusion', 'removed'),
                                      ('exact', None, 'exact_lost')):
                i = FIELDS.index(field)
                diff = sum(y[i] - x[i] for x, y in chunks)
                if gain is not None:
                    check(diff == delta[gain] - delta[drop], 'paired difference', tag, field)
                lower = sum(max(0, x[i] - y[i]) for x, y in chunks)
                upper = sum(min(x[i], x[0] - y[i]) for x, y in chunks)
                check(lower <= delta[drop] <= upper, 'unattainable pairs', tag, field)
            if arm == baseline or arm == 'blind':
                check(all(v == 0 for k, v in delta.items() if k != 'n'), 'self or blind', tag)
            if q2:
                all_phases = rows[tag[:-3]]
                check(all(v <= all_phases[k] for k, v in delta.items()), 'q2 subset', tag)
    check({key for key in rows if key.startswith('delta/')} == expected, 'paired keys')


def extra(rows):
    for k, row in rows.items():
        counts(row.values(), k)
    audit = rows['audit']
    check(audit['flags'] == 4 * audit['pauses'] and audit['full'] == audit['blind'], 'pause audit')
    check(audit['hidden'] == audit['proved'] + audit['unproved'], 'witness count')
    check(audit['decisive'] == audit['decisive_proved'] + audit['decisive_unproved'], 'decisive count')
    check(audit['decisive_proved'] <= audit['proved'] and audit['decisive_unproved'] <= audit['unproved']
          and audit['hidden_409'] + audit['hidden_0'] <= audit['unproved']
          and not audit['false_proof'], 'witness consistency')
    for mode, loss in product(('issued/', 'issued2/'), ('', '_loss')):
        original = rows[mode + 'suffix' + loss]
        check(original == rows[mode + 'blind' + loss], 'blind pause control')
        for rule in ('lease', 'safe'):
            tag = rule + loss
            current = rows[mode + tag]
            changes = [r for key, r in rows.items() if key.startswith(f'added/{tag}/')]
            # This archive has no displaced messages. The difference must exactly
            # equal the breakdown of new messages, including the twin check.
            for name in current:
                check(current[name] == original[name] + sum(r[name] for r in changes),
                      'message difference', mode, tag, name)
    for arm in ARMS:
        r = rows[arm + '/q2']
        t = rows['timing/' + arm]
        check(t['n'] == r['n'] == t['no_control'] + r['common'] == t['unavailable'] + r['possible'],
              'q2 clock samples', arm)
        check(t['own_only'] == r['own'] - r['strict'] and t['early_strict'] <= r['strict']
              and t['early_wrong'] <= r['timely_excluded']
              and t['early_strict'] + t['early_wrong'] <= r['early'], 'q2 bounds', arm)
        for delay in (30, 250):
            shifted = rows[f'lag/{delay}/{arm}']
            validate([shifted[k] for k in FIELDS], arm, delay)
            timing(shifted, arm, delay)
            check(shifted['n'] == r['n'] and shifted['common'] == r['common'], 'lag sample', arm)
            if delay == 250:
                check(shifted['early'] == 0, 'signal outside deadline', arm)
    for key, selected in rows.items():
        if key.startswith('selected/'):
            r = rows[key.removeprefix('selected/')]
            check(selected['n'] <= r['n'] - r['early'] and
                  all(selected[k] <= r[k] for k in ('excluded', 'exact', 'strict')),
                  'selected opening', key)
        if key.startswith(('issued/', 'issued2/', 'added/')):
            check(row_valid_signal(selected), 'message counters', key)
        if key.startswith('issued2/'):
            sent = rows[key.replace('issued2/', 'issued/')]
            check(all(v <= sent[k] for k, v in selected.items()), 'q2 signal subset', key)
    for loss in ('', '_loss'):
        for mode in ('base', 'cautious', 'closed'):
            calls = rows['routine/' + mode + loss]
            opened = rows['routine_open/' + mode + loss]
            check(calls['n'] == rows['transport/routine']['n'], 'routine sample')
            check(all(v <= calls[k] for k, v in opened.items()), 'routine opening subset', mode)
            check(calls['excluded'] == calls['twin_excluded'], 'routine twin', mode)


def row_valid_signal(row):
    return (max(row.values()) <= row['n'] and row['exact'] + row['excluded'] <= row['n']
            and row['usable'] + row['late'] <= row['n'] and row['premature'] <= row['excluded'])


def decision(row):
    if row is None:
        return 'absent'
    n = row['n']
    return 'pass' if 5 * row['strict'] >= 4 * n and 20 * row['excluded'] <= n else 'fail'


def show(totals):
    for arm in ARMS:
        results = []
        for group in ('all', 'static', 'mutated'):
            outcomes = [decision(totals[group].get(f'{arm}/{q}')) for q in PHASES]
            results.append(f"{group}={outcomes.count('pass')}/6 (absent={outcomes.count('absent')})")
        q2 = totals['all'][arm + '/q2']
        print(arm, *results, f"q2 strict={q2['strict']}/{q2['n']} excluded={q2['excluded']}")


def attribution(doc):
    """Bound local successes which had a control but failed a timing comparison.

    Within a phase and block, strict hits are in both sets. Intersect the
    remaining local hits and remaining matches by cardinality, without
    assuming that matching is independent of the estimate.
    """
    for arm in ('both', 'both_loss'):
        for phase in PHASES:
            key = arm + '/' + phase
            lo = hi = unmatched_or_slow = 0
            for block in doc['blocks']:
                if key not in block['counts']:
                    continue
                n, h, own, _, _, _, possible, _, _, common = block['counts'][key]
                check(h == possible, 'fixed timing ceiling', arm, phase)
                lo += max(0, own + common - n - h)
                hi += min(own, common) - h
                unmatched_or_slow += own - h
            check(0 <= lo <= hi <= unmatched_or_slow, 'split bounds', arm, phase)
            print(arm, phase, 'local hits outside strict', unmatched_or_slow,
                  'with control', (lo, hi), 'without',
                  (unmatched_or_slow - hi, unmatched_or_slow - lo))


def verify():
    doc = read('results421.json')
    seal = read('seal421.json')
    check(seal['program'] == '8e0a7d062e2a506425b708e00ad23e4233d441b1'
          and seal['observations'] == '580c1170dd3c723fede5dc362b17f53cb5d0c751221b975a6f127aa25dd16d47',
          'different capture')
    totals = aggregate(doc, seal, read('seal369.json')['tables'])
    paired(doc['blocks'], totals['all'])
    extra(totals['all'])
    openings(totals['all'])
    show(totals)
    attribution(doc)


if __name__ == '__main__':
    verify()
