"""Read-only post-hoc comparison of actually applied changes in the reservation archive."""
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'closed_loop'))
try:
    import audit_reservation as archive
finally:
    sys.path.pop(0)


POLICIES = {'static', 'phase', 'direct', 'linked'}
ACTIONS = {'a0', 'aE', 'aS'}


def check(condition):
    if not condition:
        raise ValueError('incomplete or inconsistent matched comparison')


@dataclass(frozen=True)
class Trace:
    lookups: tuple
    states: tuple
    cumulative: tuple


def extract(db, data, i, row):
    """Use service events to identify refreshes and SQLite to count delivered parts."""
    ref = data['truth'][i + 1]
    ident = ref['identity']
    key = (ident['session'], ident['task'], ident['operation'])
    box = ref['job']['target']
    saved = db.execute(
        'SELECT slot, payload, fragment FROM receipts JOIN reservations USING(box) '
        'WHERE session=? AND task=? AND operation=? AND box=? ORDER BY slot',
        (*key, box)).fetchall()
    check(len(saved) == 4)
    states, counts = [], []
    total = 0
    for slot, raw, fragment in saved:
        msg = json.loads(raw)
        check(msg['slot'] == slot == len(states) + 1)
        states.append(msg['task']['status'])
        total += int(fragment is not None)
        counts.append(total)
    first = data['service'][7 * i + 3]
    check(first['identity'] == ident and first['kind'] == 'step')
    lookups = tuple(first['answer']['lookups'])
    check(lookups in (('e',), ('s',), ('e', 's')))
    check(row['y'] == int(total == 3) and row['selected'] == row['applied'])
    check(not row['late'] and not row['errors'])
    return Trace(lookups, tuple(states), tuple(counts))


def unique_actions(group):
    """Each action contributes at most once per block, condition and task type."""
    check(set(group) == POLICIES and group['static'][0] == 'a0')
    out = {}
    for action, trace in group.values():
        check(action in ACTIONS)
        check(out.setdefault(action, trace) == trace)
    check(all(t.lookups == out['a0'].lookups for t in out.values()))
    return out


def describe(action, trace):
    check(action in ('aE', 'aS'))
    if len(trace.lookups) == 2:
        return 'both_refreshed'
    return 'refreshed' if action[1].lower() in trace.lookups else 'retained'


def compare(groups):
    coverage, patterns, roles = Counter(), Counter(), Counter()
    complete = []
    for (case, block, extra), group in sorted(groups.items()):
        observed = unique_actions(group)
        baseline = observed['a0']
        check(baseline.states == (200, 200, 200, 'done') and baseline.cumulative == (1, 2, 3, 3))
        coverage[len(observed)] += 1
        for action, trace in observed.items():
            if action == 'a0':
                continue
            category = describe(action, trace)
            pattern = (category, action, trace.states, trace.cumulative)
            patterns[pattern] += 1
            roles[category, extra] += 1
        if set(observed) == ACTIONS:
            complete.append(dict(case=case, block=block, extra=extra, refreshed=list(baseline.lookups),
                                 cumulative={a: list(t.cumulative) for a, t in sorted(observed.items())}))
    return dict(
        groups=len(groups), action_coverage={str(k): n for k, n in sorted(coverage.items())},
        pairs=[dict(changed=a, category=c, states=list(s), cumulative=list(count), n=n)
               for (c, a, s, count), n in sorted(patterns.items())],
        sides=[dict(category=c, extra=extra, n=n) for (c, extra), n in sorted(roles.items())],
        complete=complete)


def report():
    data = archive.load()
    uri = (archive.OBS / 'recipient.sqlite').as_uri() + '?mode=ro'
    groups = defaultdict(dict)
    with closing(sqlite3.connect(uri, uri=True)) as db:
        for i, row in enumerate(archive.reconcile(data, db)):
            if row['arm'] == 'reactive':
                continue
            key = row['case'], row['block'], row['extra']
            check(row['arm'] not in groups[key])
            groups[key][row['arm']] = row['applied'], extract(db, data, i, row)
    check(set(groups) == {(case, block, role) for case in archive.CASES
                          for block in range(10) for role in (False, True)})
    return compare(groups)


if __name__ == '__main__':
    results = report()
    check(results == json.loads((HERE / 'result.json').read_bytes()))
    print('Groups', results['groups'], 'complete triples', len(results['complete']),
          'matched changes', sum(p['n'] for p in results['pairs']))
