"""Recount archived 423 summaries. Standard library only, no estimator or raw events.

Paired marginals bound losses but do not recover individual agreement. Additional
messages and successful first replies are counted separately.
"""
import json
from itertools import product
from pathlib import Path
from random import Random


ROOT = Path(__file__).parent
MODES = ('', '_loss')
RULES = ('base', 'codes', 'wide', 'effect', 'safe')
PHASES = tuple(f'q{i}' for i in range(6))
FIELDS = set('n missing early exact excluded possible own common absolute relative strict '
             'possible_strict timely_excluded'.split())
CHANGES = {'gained', 'lost', 'new_excl', 'repaired'}
WHY = {'no_request', 'control_end', 'route_now', 'route_before', 'status_before'}
OUTER = {'key_no_generation', 'key_no_rank', 'key_after_stop', 'key_prefix_diff',
         'key_route_diff', 'key_local_same'}
AUDIT = WHY | OUTER | {'n', 'common', 'break_previous_generation', 'common_key_mismatch'}
SIGNAL = {'n', 'wrong', 'routine', 'late', 'premature', 'twin_excluded'}
TAGS = tuple(arm + mode for arm, mode in product(RULES[1:], MODES))
EXTRAS = {'audit/0', 'audit/1', 'routine/cautious', 'routine/cautious_loss'}
EXTRAS.update('outside/' + tag for tag in TAGS)
EXTRAS.update(f'undecided/{q}/{k}' for q, k in product(PHASES[4:], (3, 4)))
EXTRAS.update(f'{p}/{tag}/{q}' for p, tag, q in
              product(('raw', 'overlap', 'plus'), TAGS, PHASES[3:]))


def check(ok, *message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    out = dict(pairs)
    check(len(out) == len(pairs), 'duplicate JSON key')
    return out


def read(name):
    return json.loads((ROOT / name).read_bytes(), object_pairs_hook=unique)


def counts(values):
    return all(type(x) is int and x >= 0 for x in values)


def match(r, key):
    check(r.keys() == AUDIT, 'match schema', key)
    check(r['n'] == r['common'] + sum(r[f] for f in WHY), 'first cause', key)
    rejected = r['n'] - r['common'] - r['no_request']
    check(rejected == sum(r[f] for f in OUTER), 'outer partition', key)
    check(r['common_key_mismatch'] <= r['common']
          and r['break_previous_generation'] <= rejected - r['route_now'], 'generation subset', key)


def phase(r, ref, m, key):
    check(r.keys() == FIELDS | CHANGES, 'phase schema', key)
    check(r['n'] == m['n'] and r['common'] == m['common'], 'comparable sample', key)
    check(r['strict'] <= r['own'] <= r['exact'] <= r['n'] - r['missing'] - r['excluded'],
          'outcomes', key)
    check(r['strict'] <= r['possible_strict'] <= min(r['possible'], r['common'])
          and r['own'] - r['strict'] <= r['possible'] - r['possible_strict'], 'strict opportunity', key)
    check(r['missing'] <= m['no_request'] <= r['missing'] + r['early']
          and r['early'] <= r['possible'] <= r['n'] - r['missing'], 'first response', key)
    check(r['timely_excluded'] <= r['excluded']
          and r['timely_excluded'] + r['own'] <= r['possible'], 'timely exclusions', key)
    check(r['strict'] <= min(r['absolute'], r['relative'])
          and r['absolute'] + r['relative'] - r['strict'] <= min(r['own'], r['common']),
          'paired clocks', key)
    check(r['strict'] == ref['strict'] + r['gained'] - r['lost']
          and r['lost'] <= ref['strict'] and r['gained'] <= r['common'] - ref['strict'],
          'paired strict gain', key)
    # Compute removed exclusions separately from the reported value.
    removed = ref['excluded'] + r['new_excl'] - r['excluded']
    check(0 <= removed == r['repaired'] <= ref['excluded']
          and r['new_excl'] <= r['n'] - ref['excluded'],
          'paired exclusions', key)
    check(r['early'] >= ref['early'] and r['missing'] <= ref['missing']
          and r['possible'] >= ref['possible'] and r['possible_strict'] >= ref['possible_strict'],
          'added path postponed first delivery', key)
    if r is ref:
        check(not any(r[k] for k in CHANGES), 'self comparison', key)


def check_phases(rows):
    phase_keys = set()
    for q in PHASES:
        mk = 'match/' + q
        if mk not in rows:
            continue
        m = rows[mk]
        match(m, mk)
        phase_keys.add(mk)
        for mode in MODES:
            ref = rows['base' + mode + '/' + q]
            for arm in RULES:
                key = arm + mode + '/' + q
                phase_keys.add(key)
                phase(rows[key], ref, m, key)
            effect, safe = (rows[a + mode + '/' + q] for a in ('effect', 'safe'))
            check(all(safe[k] == effect[k] for k in
                      ('missing', 'early', 'possible', 'possible_strict')), 'widening time', mode, q)
            check(safe['excluded'] <= effect['excluded'] and
                  (q == 'q0' or safe['excluded'] == effect['excluded']), 'routine alternative', mode, q)
            check(safe['strict'] <= effect['strict'] and not safe['gained'],
                  'set-valued signal cannot give a singleton', mode, q)
            for delay in (30, 250):
                key = f'lag{delay}/effect{mode}/{q}'
                phase_keys.add(key)
                phase(rows[key], ref, m, key)
                check(rows[key]['early'] <= effect['early'], 'more early after delay', key)
                if delay == 250:
                    check(rows[key] == ref, '250ms outside deadline', key)
    check(phase_keys and rows.keys() - EXTRAS == phase_keys,
          'missing or orphan phase')


def signals(rows):
    for key in ('audit/0', 'audit/1'):
        a = rows[key]
        check(a.keys() == {'calls', 'pauses', 'receipts'} and a['receipts'] <= a['pauses'], key)
    check(rows['audit/0']['receipts'] == 0, 'extra receipts in control')
    for mode in MODES:
        r = rows['routine/cautious' + mode]
        check(r.keys() == {'n', 'excluded', 'twin_excluded', 'exact', 'altered'}
              and r['excluded'] == r['twin_excluded'] and r['excluded'] + r['exact'] <= r['n']
              and r['n'] == rows['routine/cautious']['n'] <= rows['audit/1']['calls'],
              'routine comparator', mode)
    for tag in TAGS:
        outside = rows.get('outside/' + tag, {'n': 0})
        check(outside.keys() == {'n'}, 'outside schema')
        sent = outside['n']
        for q in PHASES[3:]:
            suffix = '/' + tag + '/' + q
            raw, plus, overlap = (rows.get(k + suffix, {}) for k in ('raw', 'plus', 'overlap'))
            if overlap:
                check(overlap.keys() == {'n', 'disagree'}, 'overlap schema', suffix)
            for row in (raw, plus):
                if row:
                    check(row.keys() == SIGNAL and row['premature'] <= row['wrong'],
                          'signal schema', suffix)
                    check(row['twin_excluded'] == (0 if tag.startswith('safe') else row['n']),
                          'same-input routine twin', suffix)
            sent += raw.get('n', 0)
            check(raw.get('n', 0) == plus.get('n', 0) + overlap.get('n', 0), 'signal overlap', suffix)
            check(all(0 <= raw.get(f, 0) - plus.get(f, 0) <= overlap.get('n', 0)
                      for f in SIGNAL), 'signal subset', suffix)
            if tag.startswith('safe'):
                other = suffix.replace('/safe', '/effect')
                for kind, row in (('raw', raw), ('plus', plus)):
                    ref = rows.get(kind + other, {})
                    check(all(row.get(f) == ref.get(f) for f in SIGNAL - {'wrong', 'twin_excluded'})
                          and row.get('wrong', 0) <= ref.get('wrong', 0), 'safe signals', suffix)
        check(sent <= rows['audit/1']['receipts'], 'receipts by variant', tag)
        plus = [r for k, r in rows.items() if k.startswith('plus/' + tag + '/')]
        changes = [r for k, r in rows.items() if k.startswith(tag + '/q')]
        check(sum(r['new_excl'] for r in changes) <= sum(r['wrong'] for r in plus),
              'new exclusion without a wrong addition', tag)
        check(sum(r['gained'] for r in changes) <= sum(r['n'] - r['late'] for r in plus),
              'gain without timely message', tag)
        for q in PHASES:
            hit = rows.get(f'{tag}/{q}', {}).get('gained', 0)
            evidence = rows.get(f'plus/{tag}/{q}', {})
            check(hit <= evidence.get('n', 0) - evidence.get('wrong', 0),
                  'strict gain without correct message', q, tag)
    for k, r in rows.items():
        if k.startswith('undecided/'):
            check(r.keys() == {'n', 'stay', 'advance', 'other'}
                  and r['n'] == r['stay'] + r['advance'] + r['other'], 'pause partition', k)


def validate(rows):
    for key, row in rows.items():
        check(row and counts(row.values()), 'not counts', key)
        if 'n' in row:
            check(0 < row['n'] == max(row.values()), 'count bounds', key)
    check_phases(rows)
    signals(rows)


def check_design(doc, seal, calibration):
    check(doc.keys() == {'blocks', 'totals', 'ns', 'seal'}, 'summary schema')
    check(doc['seal'] == seal and seal['calibration'] == calibration, 'different seal')
    schedule = list(product(range(2), range(2), (3, 5), range(2)))
    Random(423).shuffle(schedule)
    blocks, totals = doc['blocks'], doc['totals']
    check(len(blocks) == seal['blocks'] == len(schedule), 'block count')
    parts = {k: [] for k in ('all', 'static', 'mutated', 'fast', 'slow')}
    check(parts.keys() == totals.keys(), 'partitions')
    for block, expected in zip(blocks, schedule, strict=True):
        check(block.keys() == {'pace', 'dwell', 'level', 'change', 'counts'}, 'block fields')
        design = tuple(block[k] for k in ('pace', 'dwell', 'level', 'change'))
        check(counts(design) and design == expected, 'shuffled design', expected)
        rows = block['counts']
        validate(rows)
        for group in ('all', ('static', 'mutated')[design[3]], ('fast', 'slow')[design[0]]):
            parts[group].append(rows)
    for group, subset in parts.items():
        rows = totals[group]
        validate(rows)
        check(set().union(*subset) == rows.keys(), 'partition keys', group)
        for key, row in rows.items():
            available = [r[key] for r in subset if key in r]
            check(set().union(*available) == row.keys(), 'partition fields', group, key)
            for field, value in row.items():
                check(value == sum(r.get(field, 0) for r in available), 'sum', group, key, field)
    expected = totals['all']['audit/1']['receipts']
    ns = doc['ns']
    check(ns.keys() == ({'added'} if expected else set()), 'delay groups')
    if expected:
        delay = ns['added']
        check(delay.keys() == {'n', 'low', 'median2', 'p95', 'high'} and counts(delay.values())
              and delay['n'] == expected and 2*delay['low'] <= delay['median2']
              <= 2*delay['p95'] <= 2*delay['high'], 'delay sample')


def passed(r):
    return bool(r and r['n'] and 5*r['strict'] >= 4*r['n'] and 20*r['excluded'] <= r['n'])


def report(rows, tag):
    """Keep admission for research separate from 80/5 and the same-input control."""
    data = {q: rows.get(f'{tag}/{q}', {}) for q in PHASES}
    added = [v for k, v in rows.items() if k.startswith('plus/' + tag + '/')]
    lost = sum(v.get('lost', 0) for v in data.values())
    new = sum(v.get('new_excl', 0) for v in data.values())
    grew = [q for q, v in data.items() if v and v['new_excl'] > v['repaired']]
    wrong = sum(r['wrong'] for r in added)
    routine = sum(r['routine'] for r in added)
    total = sum(r['n'] for r in added)
    twins = sum(r['twin_excluded'] for r in added)
    clean = not (lost or grew or wrong or routine)
    g3, g4, g5 = [data[q].get('gained', 0) for q in PHASES[3:]]
    print(tag, 'strict gains q3/4/5', (g3, g4, g5), 'lost', lost,
          'new exclusions', new, 'net growth by phase', grew,
          'additional wrong/routine', (wrong, routine), 'routine twin excluded', (twins, total),
          'for further tests q3', clean and g3 > 0, 'q4 or q5', clean and g4 + g5 > 0)


def verify():
    doc, seal = read('results423.json'), read('seal423.json')
    check(seal.keys() == {'program', 'observations', 'blocks', 'calibration', 'version'}
          and seal['program'] == '3a2155721a5ef32495deb71ab2b9026273d41e1a'
          and seal['version'].startswith('3.12.')
          and seal['observations'] == 'b65d3ed31ac2a53b3fda928907ab6e26f23f0bb276c37b7cc0481311dafc9289',
          'different measurement')
    check_design(doc, seal, read('seal369.json')['tables'])
    totals = doc['totals']
    all_rows = totals['all']
    check(all('match/' + q in all_rows for q in PHASES), 'overall phase coverage')
    for mode, name in product(MODES, RULES):
        tag = name + mode
        passing = {g: [q for q in PHASES if passed(t.get(f'{tag}/{q}'))]
                   for g, t in totals.items()}
        full = [all_rows[f'{tag}/{q}'] for q in PHASES]
        print(tag, 'strict', sum(r['strict'] for r in full), '/', sum(r['n'] for r in full),
              'phases meeting 80/5', passing)
        if name != 'base':
            report(all_rows, tag)
    print('q3 first control break', all_rows['match/q3'])


if __name__ == '__main__':
    verify()
