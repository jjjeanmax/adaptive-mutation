"""Audit sealed 468 aggregates without traces, models, a test rig or network.

The independent design calculation reproduces the pair allocation, directory
bits, code visibility and prior rule. The receipt and timing checks below are
identities and bounds on the published totals, not a reconstruction of clocks.
"""
from collections import Counter, defaultdict
from copy import deepcopy
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
from random import Random
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require


REV = '6025ae1f05ac0857c39278cfa43677f25af77c45'
RULES = ('open', 'copy', 'prior', 'suffix', 'six', 'agree', 'once', 'binding',
         'with_prior', 'with_suffix', 'with_six', 'with_once')
KINDS = ('separate', 'shared', 'reversed', 'missing', 'independent')
GROUPS = ('twin', 'mixed')
LOSS = ('full', 'fifth', 'none')
PACE = ('light', 'heavy')
PHASES = ('q0', 'q5')
LOGIC = 'n attempts arrived good first_block later h e all_h all_e'
FIELDS = set((LOGIC+' strict all_strict timely_good').split())
BOUND = RULES[7:]


def design():
    """Recreate only assignment counts, with no sample data or model code."""
    same = Counter()
    expected = defaultdict(Counter)
    for block in range(8):
        rng = Random(f'468/pairs/{block}/False')
        for pair in range(16):
            rng.sample(range(1, 10_000_000), 2)  # consume two distinct recipient draws
            bits = rng.randrange(4)
            order = rng.sample((0, 5), 2)
            random_mismatch = tuple(bool(bits & (1 << order.index(q))) for q in (0, 5))
            group = 'twin' if pair < 8 else 'mixed'
            assignments = dict(separate=(False, True), shared=(False, False),
                               reversed=(True, False), missing=(False, False),
                               independent=random_mismatch)
            for kind, mismatch in assignments.items():
                for rule in RULES:
                    identical = group == 'twin' and (rule not in BOUND or mismatch[0] == mismatch[1])
                    same[f'{kind}/{group}/{rule}'] += 6*int(identical)
                for loss in LOSS:
                    # The prior needs an O/401 at index 1 and at least one
                    # visible C/200 before H or J. A long history has three Cs.
                    def visible(i):
                        return loss == 'full' or loss == 'fifth' and i % 5 != block % 5
                    prior = []
                    for q in (0, 5):
                        long = pair % 4 >= 2 if pair < 8 else (q == 5) != (pair in (12, 15))
                        prior.append(bool(pair % 2 and visible(1) and
                                          any(visible(i) for i in range(3, 6 if long else 4))))
                    for rule in ('prior', 'binding', 'with_prior'):
                        denied = prior if rule == 'prior' or (
                            rule == 'with_prior' and kind == 'missing') else mismatch
                        cell = expected[f'{kind}/{group}/{rule}']
                        cell.update(block0=2*denied[0], block5=2*denied[1],
                                    both=2*int(not denied[0] and denied[1]))
    return same, expected


def check_row(key, row, n):
    require(set(row) == FIELDS and row['n'] == n, key)
    require(all(type(x) is int and 0 <= x <= 3*n for x in row.values()), key)
    a, d, first, later = numbers(row, 'attempts arrived first_block later')
    h, e, s, hs, es, ss, good, t = numbers(row, 'h e strict all_h all_e all_strict good timely_good')
    require(first <= n and later <= first and d == n-first+later, key)
    # All stopped jobs must have reached third refusal. The other jobs
    # either succeeded immediately or after one/two additional attempts.
    require(n+2*(n-d)+later <= a <= n+2*first, key)
    require(later == 0 and a == n+2*first, ('observed retry effect', key))
    require(s <= h <= n-e and s <= ss <= hs <= a-es, key)
    require(t <= good and good == (d if key.endswith('q0') else n-d), key)
    if key.endswith('q0'):
        # Every retry was a refusal, so none can improve a correct q0.
        require(first == e and hs == h and es == e+2*first and ss == s, key)
        require(s <= t <= s+good-h, key)
    else:
        # Exactly three q5 singletons are needed to prevent delivery.
        require(first == h == good and hs == 3*h and es == e, key)
        require(t <= s and 2*t <= ss-s <= 2*h and ss <= 2*h+t, key)


def pairs(doc, same, expected):
    outcomes = doc['outcomes']
    for kind, group, rule in product(KINDS, GROUPS, RULES):
        key = f'{kind}/{group}/{rule}'
        p = doc['pairs'][key]
        x, y = [outcomes[key+'/'+q] for q in PHASES]
        n, equal, both = numbers(p, 'n same both')
        require(set(p) == {'n', 'same', 'both'} and n == 384 and equal == same[key], key)
        require(max(0, x['good']+y['good']-n) <= both <= min(x['good'], y['good'], n-equal), key)
        if equal == n:
            require(not both and x['good']+y['good'] == n, key)
            require(numbers(x, 'attempts arrived first_block') == numbers(y, 'attempts arrived first_block'), key)
            require(x['e'] == y['h'] and x['h'] == y['e'], key)
        if key in expected:
            require((x['first_block'], y['first_block'], both) ==
                    numbers(expected[key], 'block0 block5 both'), key)
        if rule == 'binding' and kind == 'missing':
            require(all(not r['h'] and not r['e'] and r['arrived'] == n for r in (x, y)), key)
        if rule.startswith('with_'):
            base = rule[5:] if kind == 'missing' else 'binding'
            peer = f'{kind}/{group}/{base}'
        elif rule == 'once':
            peer = f'{kind}/{group}/agree'
        else:
            peer = f'shared/{group}/{rule}' if rule not in BOUND else key
        require(p == doc['pairs'][peer], (key, peer))
        for q in PHASES:
            require(numbers(outcomes[key+'/'+q], LOGIC) == numbers(outcomes[peer+'/'+q], LOGIC), key)


def times(wait, count, key):
    n, total, p, q, peak = numbers(wait, 'n total p50 p95 peak')
    require(n == count and 0 <= p <= q <= peak < 250_000_000, key)
    # Nearest ranks fix the size of the three intervals between quantiles.
    lo, hi = (n+1)//2, (95*n+99)//100
    require((hi-lo)*p+(n-hi)*q+peak <= total <= lo*p+(hi-lo)*q+(n-hi)*peak, key)


def validate(doc):
    seal = doc['seal']
    require(tuple(seal['rules']) == RULES and seal['blocks'] == 8*5*3*2, 'plan')
    require(seal['states'] == dict(suffix=95, direct=275, binary=293, six=2098), 'training')
    require(len(doc['pairs']) == 120 and len(doc['wait_ns']) == 24, 'size')
    totals = defaultdict(Counter)
    for name, dimensions, n in [('outcomes', (KINDS, GROUPS), 384), ('strata', (LOSS, PACE), 640)]:
        table = doc[name]
        require(len(table)*n == 2*3840*len(RULES), name)
        for a, b, rule, phase in product(*dimensions, RULES, PHASES):
            key = f'{a}/{b}/{rule}/{phase}'
            row = table[key]
            check_row(key, row, n)
            totals[name, rule, phase].update(row)
            if rule in ('open', 'copy'):
                require(row['arrived'] == row['attempts'] == n and row['h'] == row['e'] == 0, key)
            if rule == 'once':
                other = table[f'{a}/{b}/agree/{phase}']
                require(numbers(row, LOGIC) == numbers(other, LOGIC), key)
                require(row['h'] <= table[f'{a}/{b}/six/{phase}']['h'] and
                        row['e'] <= table[f'{a}/{b}/six/{phase}']['e'], key)
            if name == 'strata':
                require(numbers(row, LOGIC) == numbers(table[f'{a}/light/{rule}/{phase}'], LOGIC), key)
                if rule in ('binding', 'suffix', 'with_suffix'):
                    require(numbers(row, LOGIC) == numbers(table[f'full/{b}/{rule}/{phase}'], LOGIC), key)
                if a == 'none' and rule in ('agree', 'once'):
                    require(numbers(row, LOGIC) == numbers(table[f'none/{b}/six/{phase}'], LOGIC), key)
    for rule, q in product(RULES, PHASES):
        x, y = totals['outcomes', rule, q], totals['strata', rule, q]
        require(x == y and x['n'] == 3840, (rule, q))
    for pace, rule in product(PACE, RULES):
        attempts = sum(doc['strata'][f'{loss}/{pace}/{rule}/{q}']['attempts']
                       for loss, q in product(LOSS, PHASES))
        key = pace+'/'+rule
        times(doc['wait_ns'][key], attempts, key)
    pairs(doc, *design())
    return {(r, q): totals['outcomes', r, q] for r, q in product(RULES, PHASES)}


def negative_checks(doc):
    """Mutate only temporary copies. Exercise arithmetic before any digest test."""
    for table, key, field, delta in (
            ('pairs', 'independent/twin/binding', 'same', -1),
            ('pairs', 'independent/mixed/binding', 'both', -1),
            ('outcomes', 'shared/mixed/open/q0', 'arrived', -1),
            ('outcomes', 'shared/twin/six/q5', 'attempts', -1),
            ('strata', 'full/light/once/q0', 'later', 1),
            ('strata', 'none/heavy/once/q5', 'strict', 999),
            ('strata', 'full/heavy/once/q0', 'timely_good', -1),
            ('wait_ns', 'light/prior', 'n', -1)):
        fault = deepcopy(doc)
        fault[table][key][field] += delta
        try:
            validate(fault)
        except ValueError:
            continue
        raise ValueError(('missed fault', table, key, field))


def summary(doc, totals):
    # Report task outcomes separately from singleton phase predictions.
    for rule, expected in [('prior', (1070, 1090, 30)), ('suffix', (1440, 2400, 1440)),
                           ('six', (2140, 2820, 1020)), ('agree', (1440, 2400, 1440)),
                           ('once', (1440, 2400, 1440)), ('binding', (1206, 1188, 966)),
                           ('with_once', (1494, 1668, 1254))]:
        p = sum((Counter(doc['pairs'][f'{kind}/{group}/{rule}'])
                 for kind, group in product(KINDS, GROUPS)), Counter())
        t0, t5 = totals[rule, 'q0'], totals[rule, 'q5']
        require((t0['n']-t0['good'], t5['good'], p['both']) == expected, rule)
        require(p['n'] == t0['n'] == t5['n'] == 3840, rule)
        require(p['same'] == (924 if rule in BOUND else 1920), rule)
    for phase, expected in [('q0', (1700, 1440, 1483, 6720, 1700, 4320, 1483, 2062)),
                            ('q5', (2400, 1020, 2093, 8640, 7200, 1020, 6426, 1793))]:
        x = totals['once', phase]
        slopes = numbers(x, 'h e strict attempts all_h all_e all_strict timely_good')
        require(slopes == expected, phase)
        print('once', phase, 'first H/E/strict of 3840; attempts, H/E/strict; timely tasks', slopes)
    print('No delivery after a refusal. Both outcomes correct in 1440/3840 pairs for once, agree and suffix.')


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    d = source('468', REV, 'release', (
        'test_schedule468.py', 'capture467.py', '@phase_source467c.py',
        '@phase_pending467b.py', '@phase_scope467.py', '@phase_projection462.py'))
    totals = validate(d)
    negative_checks(d)
    # The original seal covers individual events. This separate fingerprint
    # fixes the exact local aggregate, including timing, at the time of review.
    data = json.dumps(d, sort_keys=True, separators=(',', ':')).encode()
    require(sha256(data).hexdigest() == '9de5311411800f5c32c2654a5d93c33bda7d4a990f80daea835e77f939d4d156',
            '468 aggregate')
    summary(d, totals)
    print('468 passed: 240 blocks, 12 policies, 8 altered aggregates rejected.')


if __name__ == '__main__':
    main()
