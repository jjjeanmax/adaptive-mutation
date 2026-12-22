"""Retrospective check of phase sensitivity on the frozen reservation archive.

Keep the reference, deadline, order evidence, history, forecast and action rule
fixed. Perturb only the estimated labels at the input of the decision rule.
No counterfactual service outcomes are inferred.
"""
from collections import Counter
from contextlib import closing
from itertools import permutations
import json
import sqlite3

import audit_reservation as archive
from reservation.monitor import PHASES, MS, action, check, view


def audit():
    data = archive.load()
    uri = (archive.OBS / 'recipient.sqlite').as_uri() + '?mode=ro'
    with closing(sqlite3.connect(uri, uri=True)) as db:
        rows = list(archive.reconcile(data, db))
    check(archive.score(rows) == json.loads((archive.c.BASE / 'result.json').read_bytes()))
    # These four arms passed the background service checks on every task.
    # Reactive refresh is deliberately not included (40 failed background requests).
    paired = {}
    for arm in ('static', 'direct', 'linked', 'phase'):
        pairs = {}
        selected = []
        for i, (row, ref, frame) in enumerate(zip(
                rows, data['truth'][1:], data['issued'][::2], strict=True)):
            if row['arm'] != arm:
                continue
            check(row['y'] in (0, 1) and not row['errors'] and not row['late'])
            check(row['ack'] < 250 * MS and row['selected'] == row['applied'])
            key = row['case'], row['block']
            group = pairs.setdefault(key, {})
            check(row['extra'] not in group)
            group[row['extra']] = row['y']
            if arm in ('linked', 'phase'):
                start = 14 * i
                selected.append((row, ref, frame, view(*data['calls'][start:start + 3])))
        check(len(pairs) == 80 and all(set(pair) == {True, False} for pair in pairs.values()))
        # First bit: extra goal completed. Second: routine goal completed.
        counts = Counter((pair[True], pair[False]) for pair in pairs.values())
        check((counts[0, 1], counts[1, 0], counts[1, 1]) == {
            'static': (0, 0, 80), 'phase': (12, 4, 64),
            'linked': (10, 10, 60), 'direct': (10, 10, 60)
        }[arm])
        print(arm, 'extra/routine', sorted(counts.items()))
        paired[arm] = pairs
        if selected:
            sensitivity(arm, selected)
    compare_pairs(paired)


def compare_pairs(paired):
    """Compare actual outcomes, not proposed actions, at identical case/block keys."""
    keys = set(paired['direct'])
    check(keys == {(case, i) for case in archive.CASES for i in range(10)})
    check(all(set(arm) == keys for arm in paired.values()))
    # First bit is extra completion, second bit is routine completion.
    def outcome(arm, key):
        pair = paired[arm][key]
        return pair[True], pair[False]

    check(all(outcome('direct', k) == outcome('linked', k) for k in keys))
    for case in archive.CASES:
        counts = Counter((outcome('phase', k) == (0, 1),
                          outcome('direct', k) == (0, 1))
                         for k in keys if k[0] == case)
        expected = {
            'steady': {(True, True): 4, (False, True): 6},
            'flip': {(True, False): 4, (False, False): 6},
            'gap': {(True, False): 4, (False, False): 6},
        }.get(case, {(False, False): 10})
        check(counts == expected)
        print(case, 'joint success (history, direct)', sorted(counts.items()))


def perturb(arm, selected, mapping):
    """None substitutes the reference only as an offline sensitivity control."""
    changes = correct = excluded = uncertain = 0
    for row, ref, frame, observations in selected:
        supplied = frame['answer']
        phases = [row['truth']] if mapping is None else sorted(mapping[q] for q in supplied['phases'])
        altered = dict(supplied, phases=phases)
        candidate = action(arm, ref['identity'], observations, frame['tick'], altered, ref['seed'])
        changes += candidate != row['selected']
        correct += phases == [row['truth']]
        excluded += row['truth'] not in phases
        uncertain += len(phases) > 1
    return changes, correct, excluded, uncertain


def sensitivity(arm, selected):
    check(len(selected) == 160 and PHASES[0] == 'q0')
    identity = dict(zip(PHASES, PHASES))
    check(perturb(arm, selected, identity) == (0, 90, 30, 40))
    unchanged = []
    differences = Counter()
    for codes in permutations(PHASES[1:]):
        mapping = dict(zip(PHASES, ('q0', *codes)))
        changes, good, excluded, uncertain = perturb(arm, selected, mapping)
        differences[changes] += 1
        if not changes:
            unchanged.append((good, excluded, uncertain))
            if arm == 'phase':
                check(mapping['q4'] == 'q4' and mapping['q5'] == 'q5')
    check(len(unchanged) == {'linked': 120, 'phase': 6}[arm])
    # Positive control: altering the routine veto must be observable.
    veto = perturb(arm, selected, dict(identity, q0='q5', q5='q0'))[0]
    oracle = perturb(arm, selected, None)[0]
    check((veto, oracle) == {'linked': (100, 50), 'phase': (80, 40)}[arm])
    check(min(unchanged) == {'linked': (50, 90, 40), 'phase': (66, 66, 40)}[arm])
    print(arm, 'number of changed choices -> permutations', sorted(differences.items()))
    print('unchanged, (correct, excluded, uncertain) -> permutations', sorted(Counter(unchanged).items()))
    print('q0/q5 swap, changed choices', veto)
    print('reference supplied, changed choices', oracle)
    correct = [row for row, *_ in selected if row['extra'] and row['phases'] == [row['truth']]]
    check(len(correct) == 40)
    check(sum(r['y'] == 0 for r in correct) == {'linked': 10, 'phase': 12}[arm])
    print('correct extra, (condition, changed service, completed) -> tasks',
          sorted(Counter((r['case'], r['applied'] != 'a0', r['y']) for r in correct).items()))


if __name__ == '__main__':
    audit()
