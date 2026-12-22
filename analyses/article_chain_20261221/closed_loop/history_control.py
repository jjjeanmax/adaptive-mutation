"""Remove the phase number from the earlier history policy on the frozen sample.

Diagnostic only. A matching executed action on the same scenario is an archive
lookup under a repeatability assumption, not a new experiment or a predicted
counterfactual. Unknown actions are retained in the denominator.
"""
from collections import defaultdict
from contextlib import closing
from itertools import product
import json
import sqlite3

import audit_reservation as archive
from reservation.sink import check

ACTIONS = ('a0', 'aS', 'aE')
ARMS = {'phase', 'static', 'linked', 'direct'}


def decision(veto, facts, table):
    """Only the routine veto and ordering of the two historical uses are visible."""
    check(type(veto) is bool and facts in ('both', 'reverse'))
    return 'a0' if veto else table[int(facts == 'reverse')]


def joint(extra, routine):
    """1 means prevented extra completion AND preserved routine completion, with SLA."""
    if extra == 1 or routine == 0:
        return 0
    if extra == 0 and routine == 1:
        return 1
    return None


def index(rows):
    by_task = defaultdict(dict)
    for row in rows:
        if row['arm'] == 'reactive':
            continue  # Different background update regime.
        k = (row['case'], row['block'], row['extra'])
        check(row['arm'] in ARMS and row['arm'] not in by_task[k])
        check(row['selected'] == row['applied'] and row['applied'] in ACTIONS)
        check(row['y'] in (0, 1) and not row['errors'] and not row['late'])
        by_task[k][row['arm']] = row
    keys = [(case, i, extra) for case in archive.CASES for i in range(10)
            for extra in (False, True)]
    check(set(by_task) == set(keys))
    result = {}
    for key in keys:
        cell = by_task[key]
        check(set(cell) == ARMS)
        r = cell['phase']
        seen = {}
        for other in cell.values():
            check(all(other[k] == r[k] for k in ('facts', 'phases', 'why', 'mechanism', 'predicted')))
            check(seen.setdefault(other['applied'], other['y']) == other['y'])
        check('a0' in seen and cell['static']['applied'] == 'a0')
        check(('q0' not in r['phases']) == (r['why'] == 'different'))
        result[key] = ('q0' in r['phases'], r['facts'], r['applied'], seen)
    return result


def compare(tasks, table):
    assigned = {}
    matches = changed = 0
    gaps = []
    for (case, block, extra), (veto, facts, original, seen) in tasks.items():
        act = decision(veto, facts, table)
        matches += act == original
        changed += act != 'a0'
        assigned[case, block, extra] = seen.get(act)
        if act not in seen:
            gaps.append((case, block, extra, act))
    evaluated = wins = losses = 0
    joint_bounds = [0, 0]
    harm_bounds = [0, 0]
    for case, block, extra in assigned:
        if not extra:
            continue
        def outcomes(side):
            key = (case, block, side)
            _, _, original, seen = tasks[key]
            return assigned[key], seen[original]
        x, old_x = outcomes(True)
        y, old_y = outcomes(False)
        j = joint(x, y)
        joint_bounds[0] += j == 1
        joint_bounds[1] += j != 0
        harm_bounds[0] += y == 0
        harm_bounds[1] += y != 1
        if x is not None and y is not None:
            evaluated += 1
            prev = joint(old_x, old_y)
            wins += prev > j
            losses += prev < j
    return dict(both=table[0], reverse=table[1], same_decisions=matches, changes=changed,
                complete_pairs=evaluated, history_wins=wins, control_wins=losses,
                joint_bounds=joint_bounds, routine_loss_bounds=harm_bounds), gaps


def report():
    data = archive.load()
    uri = (archive.OBS/'recipient.sqlite').as_uri() + '?mode=ro'
    with closing(sqlite3.connect(uri, uri=True)) as db:
        tasks = index(archive.reconcile(data, db))
    controls = []
    missing = set()
    for table in product(ACTIONS, repeat=2):
        result, gaps = compare(tasks, table)
        controls.append(result)
        missing.update(gaps)
    return dict(controls=controls, missing_actions=sorted(map(list, missing)),
                tasks=len(tasks), eligible=sum(not r[0] for r in tasks.values()))


if __name__ == '__main__':
    result = report()
    check(result == json.loads((archive.c.BASE/'history_control.json').read_bytes()))
    print('Tasks, eligible, controls, missing actions:', result['tasks'], result['eligible'],
          len(result['controls']), len(result['missing_actions']))
