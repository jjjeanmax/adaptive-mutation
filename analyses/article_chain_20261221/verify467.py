"""Offline audit of 467 and 467b. No lab traces or new timing measurements.

The published histograms support conservation and order checks. Individual
queue events, per-session timestamps and block signs cannot be reconstructed.
"""
from collections import Counter
from fractions import Fraction
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify462 import source, numbers, require


LOADS = dict(serial=0, light=80_000, heavy=4_000)
A = ('open', 'copy', 'simple', 'blended', 'direct', 'scope')
B = ('open', 'copy', 'scope', 'direct', 'early', 'plain', 'blind')
EARLY = B[-3:]
SOURCES = ('r04', 'r05')
COUNTS = dict(start=712, q1=594, q2=624, q3=648, q4=641, q5=663,
              back=247, repeat=193, side=4322)
BASE = 'n w h e first excluded twin_e'
LIMIT = 250_000_000


def digest(obj):
    return sha256(json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def clocks(doc, key, pending):
    mode, rule = key.split('/')
    names = (['pre', 'fifo', 'make', 'deliver', 'response'] if pending else
             ['fifo', 'compute', 'until_answer', 'work', 'response', 'from_change'])
    if mode != 'serial':
        names.extend(['lag'] if pending else ['lag', 'offered'])
    d = {k: doc['delays'][key+'/'+k] for k in names}
    for k, row in d.items():
        n, total, p, q, peak = numbers(row, 'n total p50 p95 peak')
        # Nearest ranks. Bound the total by filling each rank interval
        # with its lowest or highest possible observation.
        l, h = (n+1)//2, (95*n+99)//100
        require(n == (1104 if k == 'from_change' else 8644), (key, k))
        require(0 <= p <= q <= peak < LIMIT, (key, k))
        require((h-l)*p+(n-h)*q+peak <= total <= l*p+(h-l)*q+(n-h)*peak, (key, k))
    t = {k: r['total'] for k, r in d.items()}
    if pending:
        require(t['pre']+t['fifo'] <= t['deliver'] <= t['response'], key)
        require(d['make'] == d['pre' if rule in EARLY else 'deliver'], key)
        if 'lag' in d:
            require(d['response']['peak']+d['lag']['peak'] < LIMIT, key)
    else:
        require(t['fifo']+t['compute'] == t['until_answer'], key)
        require(t['fifo']+t['work'] == t['response'] >= t['until_answer'], key)
        if 'lag' in d:
            require(t['lag']+t['response'] == t['offered'], key)


def actual(doc, key, rows, totals, pending):
    """Reconcile grouping by phase at submission with grouping at the service."""
    at_start = [rows['start']+rows['side']+rows['back'], rows['q1']+rows['repeat']]
    at_start.extend(rows[f'q{q}'] for q in range(2, 6))
    rule = key.split('/')[1]
    limits = (dict(made='shift', issue='stale', read='past') if pending
              else dict(issue='stale', read='stale'))
    for when, bound in limits.items():
        cells = [doc['actual'][f'{key}/{when}/{q}'] for q in range(6)]
        for c, old in zip(cells, at_start, strict=True):
            same = c['n']-c['shifted']
            require(0 <= same <= old['n'], (key, when))
            require(c['h']+c['e'] == (0 if rule in A[:2] else c['n']), (key, when))
            require(c['h'] <= old['h']+c['shifted'], (key, when))
            if pending:
                require(0 <= c['shifted_e'] <= min(c['shifted'], c['e']), key)
                require(0 <= c['e']-c['shifted_e'] <= min(same, old['e']), key)
        z = sum(map(Counter, cells), Counter())
        # A phase may change twice and be back at the original q.
        stale = totals[bound] + (totals['crossed'] if not pending and when == 'read' else 0)
        require(z['n'] == totals['n'] and z['shifted'] <= stale, (key, when))
        require(abs(z['e']-totals['e']) <= z['shifted'], (key, when))
        if not pending:
            prefix = 'issue' if when == 'issue' else 'gate'
            require((z['h'], z['e']) == (totals[prefix+'_h'], totals[prefix+'_e']), key)
        elif when == 'made' and rule not in EARLY:
            require(cells == [doc['actual'][f'{key}/issue/{q}'] for q in range(6)], key)
        if not z['shifted']:
            require(all(numbers(c, 'n h e') == numbers(x, 'n h e')
                        for c, x in zip(cells, at_start, strict=True)), key)


def pairs(doc, totals, pending):
    target, others = ('early', ('scope', 'plain', 'blind')) if pending else (
        'scope', ('direct', 'blended', 'simple'))
    fields = dict(final='final', first='first_final', e='e') if pending else dict(
        valid='valid', h='h', first='first_valid', e='e')
    require(len(doc['pairs']) == 2*3*3*len(fields), target)
    for mode, other, metric in product(LOADS, others, fields):
        diff = 0
        for src in SOURCES:
            key = f'{src}/{mode}/{other}/{metric}'
            n, up, down, delta = numbers(doc['pairs'][key], 'n up down delta')
            # Per block three sessions, two full endings and one quiet ending.
            maximum = 8+8+7 if metric == 'first' else 2*8*(7+7+6)
            require(n == 24 and 0 <= up <= n-down <= n, key)
            require(up-maximum*down <= delta <= maximum*up-down, key)
            diff += delta
        f = fields[metric]
        require(diff == totals[mode, target][f]-totals[mode, other][f], (mode, other, f))


def check(doc, rules, ref=None):
    pending = ref is not None
    seal = doc['seal']
    require(seal['blocks'] == 144 and tuple(seal['rules']) == rules and seal['loads'] == LOADS, rules)
    expected = (210, 378, 119, 4) if pending else (180, 216, 132, 8)
    require(tuple(len(doc[k]) for k in ('by', 'actual', 'delays', 'prep')) == expected, rules)
    for src, rule in product(SOURCES, ('early', 'plain') if pending else rules[2:]):
        v = doc['prep'][src+'/'+rule]
        require(0 < v['states'] <= 8192 and v['ns'] > 0, (src, rule))
    totals = {}
    for mode, rule in product(LOADS, rules):
        key = mode+'/'+rule
        require(doc['by'][key+'/quiet'] == dict(n=48, w=48), key)
        rows = {}
        for label, n in COUNTS.items():
            tag = key+'/'+label
            row = doc['by'][tag]
            require(all(type(v) is int and 0 <= v <= n for v in row.values()), tag)
            w = 48 if label in ('back', 'repeat') else 144
            require((n, w) == numbers(row, 'n w'), tag)
            require(row['first'] <= row['h'] and row['excluded'] <= row['e'], tag)
            if rule in ('open', 'copy'):
                require(row['h'] == row['e'] == row['twin_e'] == 0, tag)
            else:
                require(row['h']+row['e'] == n and row['first']+row['excluded'] == w, tag)
                zero = label in ('start', 'side', 'back')
                require(row['twin_e'] == row['e'] if zero else row['twin_e'] >= row['h'], tag)
            require(row['first_valid'] <= min(row['first'], row['valid']), tag)
            require(row['valid'] <= row['strict'] <= row['h'], tag)
            if pending:
                require(row['first_final'] <= min(row['first_valid'], row['final']), tag)
                require(row['final'] <= min(row['valid'], row['ceiling']), tag)
                require(row['valid'] <= min(row['current'], row['ready']), tag)
                require(row['shift'] <= row['stale'] <= row['past'], tag)
                require(row['late_start'] <= row['timer'] <= n-row['ceiling'], tag)
                require(not row['unserved'] and not row['lagged'], tag)
                if rule in EARLY:
                    require(row['pending'] <= row['unseen'], tag)
                else:
                    require(not row['unseen'] and row['shift'] == row['stale'], tag)
                if mode == 'serial':
                    require(row['final'] == row['valid'] == row['strict'] and not row['pending'], tag)
                if rule in ('scope', 'direct'):
                    require(numbers(row, BASE) == numbers(ref['by'][tag], BASE), tag)
                if rule == 'blind' or mode == 'serial' and rule in EARLY:
                    same_as = dict(blind='blind', early='scope', plain='direct')[rule]
                    require(numbers(row, BASE) == numbers(doc['by'][f'serial/{same_as}/{label}'], BASE), tag)
            else:
                require(row['strict'] <= row['pair'] <= row['local'] == row['h'], tag)
                require(row['first_valid'] <= min(row['first_live'], row['first_strict']), tag)
                require(row['in_fifo'] <= row['stale'] and row['first_stale'] <= w, tag)
                require(row['read_fresh']+row['crossed']+row['stale'] == n, tag)
                require(row['valid']+row['strict_old'] == row['strict'], tag)
                require(row['valid'] <= row['fresh_correct'] <= row['live'] == row['h']-row['stale_h'], tag)
                require(row['valid'] <= row['possible'] <= row['read_fresh'], tag)
                require(not row['missed'] and row['local_possible'] == n, tag)
                require(numbers(row, BASE) == numbers(doc['by'][f'serial/{rule}/{label}'], BASE), tag)
            rows[label] = Counter(row)
        t = totals[mode, rule] = sum(rows.values(), Counter())
        require((t['n'], t['w']) == (8644, 1104) and t['n'] == 2*rows['side']['n'], key)
        require(mode != 'serial' or not t['stale'], key)
        if pending and rule == 'blind':
            require(t['unseen'] == t['n']-2*seal['blocks'], key)
        actual(doc, key, rows, t, pending)
        clocks(doc, key, pending)
    pairs(doc, totals, pending)
    return totals


def external():
    # Only the transcribed rates. Do not fetch a PDF or run the network verifier.
    from external467 import POLICIES, reconstruct
    result = reconstruct()
    require(len(POLICIES) == len(result['policies']) == 9, 'external policies')
    passed = {}
    for model, rates in POLICIES.items():
        row = result['policies'][model]
        m, x, r, total = numbers(row, 'missed_declines let_through_executed held_read_only let_through_total')
        require(total == x+m, model)
        for value, n, rate in zip((1540-total, m, 1205-x, r), (1540, 335, 1205, 919), rates, strict=True):
            require(0 <= value <= n and abs(Fraction(1000*value, n)-rate) <= Fraction(1, 2), model)
        if m <= 335//20:
            passed[model] = total
    require(len(passed) == result['passing_policies'] == 5 and max(passed.values()) == 261, 'passed')
    require(result['largest_throughput_within_limit'] == ['gpt-oss-20b', 261], 'external maximum')
    require(result['held_in_table2'] == [387, 351, 288, 3], 'held by Sonnet')
    require(numbers(result, 'daily daily_executed daily_declined unknown_margin_cases') == (431, 417, 14, 15),
            'daily requests')
    odds, differences = [], []
    for h in range(15):
        executed = (351, 66, 387, 401)
        declined = (h, 14-h, 291-h, 30+h)
        require(sum(declined) == 335 and sum(executed) == 1205, 'margins')
        require(min(h, 351)+min(14-h, 66) == result['pairs_same_type_and_decision'] == 14, 'pairs')
        odds.extend(Fraction(d, a) for d, a in zip(declined, executed, strict=True))
        differences.append(Fraction(291-h, 678-h)-Fraction(h, 351+h))
    require(max(odds) == Fraction(291, 387) and min(executed)*20 > 1205, 'cell budget')
    require(result['max_expected_decline_recall_pct_at_5pct_false_declines'] ==
            round(float(max(odds)*Fraction(1205*5, 335)), 4) == 13.5237, 'recall bound')
    require(result['min_decline_difference_within_held_pp'] ==
            round(float(100*min(differences)), 4) == 37.8813, 'difference')
    require(numbers(result['retrospective_daily_only'], 'additional_requests_vs_best additional_executed_vs_best')
            == (431-261, 417-248), 'retrospective')
    print('External arithmetic: 9 rules, 15 margins, 14 possible pairs, 0 added phase labels')


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    d = source('467', '3ee2a40e80d8cf4583e8e22d8741e7d67c4fd985', 'scope',
               ('test_arrival467.py', 'capture466d.py', '@phase_inline466d.py'))
    b = source('467b', 'a0f818d875e2c5d4253c4148dae96c338700626e', 'pending',
               ('capture467.py', '@phase_scope467.py', 'results467.json', 'external467.py', 'EXTERNAL467.md'))
    require(digest(b['prep']) == b['seal']['prep'], '467b model preparation')
    a_totals, b_totals = check(d, A), check(b, B, d)
    for mode, first, second in (
            ('serial', (8502, 142, 0, 0, 1731, 341), (1803, 1457, 288, 0, 0)),
            ('light', (8502, 142, 13, 13, 6584, 784), (8421, 5218, 591, 74, 75)),
            ('heavy', (8502, 142, 3545, 3534, 623, 155), (8429, 1732, 165, 8353, 8353))):
        require(numbers(a_totals[mode, 'scope'], 'h e stale in_fifo valid first_valid') == first, mode)
        require(numbers(b_totals[mode, 'early'], 'ready final first_final pending unseen') == second, mode)
        print(mode, '467 scope H/E/stale/in FIFO/valid/first', first,
              '467b early ready/final/first/pending/unseen', second)
    # Independent reference for the saved aggregate. This is not a reconstruction
    # of the unretained per-call observations in the collection seal.
    require(digest(b) == '900ced8d7b82c02c6318d244a31747dd0d52ee867c4f60ec1a6e827b2be65acd',
            '467b saved aggregate')
    external()
    print('467 and 467b aggregate checks passed. Each arm has 8644 calls and 1104 first calls plus 48 silent transitions.')


if __name__ == '__main__':
    main()
