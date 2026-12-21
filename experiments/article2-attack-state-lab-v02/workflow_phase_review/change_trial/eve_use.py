"""Final release bound to the exact receiving peer, isolated trial only."""
import argparse
from collections import Counter
from pathlib import Path
from random import Random

from . import eve_effect as e, eve_effect_score as audit, eve_trial as trial, run
from ..evaluate import require
from ..task_delivery import recover, MATCH

PLAN = '33aed42fc773980310c0161b3cc4f14ffb9b3f4e'
VARIANTS = ('retry_only', 'channel_bound')
CASES = ('stable', 'future', 'missing', 'foreign')


def schedule():
    rng = Random(211843)
    for block in range(4):
        pairs = []
        for condition in CASES:
            for resource in trial.RESOURCES:
                exercise = rng.randrange(2)
                pairs.extend((block, condition, resource, exercise, variant) for variant in VARIANTS)
        rng.shuffle(pairs)
        yield from pairs


def check(rows, lane, dest, at, matches):
    row = rows[lane]
    second = row['transfers'][1]
    sent, proof = e.visible(rows, lane)[1]
    if row['queries']:
        proof = recover(sent, e.messages(row, row['queries']), row['tick_ns'])
    same = False
    if proof is not None:
        record = proof['record']
        same = (proof['channel'] == record['role'] == second['channel'] == dest
                and all(sent[k] == record[k] for k in MATCH)
                and record['session'] == row['session'] and record['task'] == row['task']
                and record['operation'] == row['operation'] and record['resource'] == row['resource']
                and record['part'] == 2 and matches)
    reason = ('prior_rule' if e.hold_fixture(row, at) else
              'recipient_changed' if row['comparison'] == 'channel_bound' and not same else 'release')
    return dict(destination=dest, same_transport=matches, proof_bound=same, reason=reason)


def release(rows, lane, prior, current, dest, now):
    row = rows[lane]
    # Snapshot object references, do not look up the recipient again after validation.
    transport = dict(current)
    same = prior[row['transfers'][1]['channel']] is transport[dest]
    at = now()
    decision = check(rows, lane, dest, at, same)
    row.update(use_ns=at, hold=decision['reason'] != 'release', check=decision)
    if not row['hold']:
        row['transfers'].append(trial.dispatch(transport, row, 3, dest, now))


def check_release(rows, lane, comparison, destination):
    row = rows[lane]
    require(row['comparison'] == comparison, 'unregistered comparison')
    # In this study each guest role uses one persistent channel per lane.
    expected = check(rows, lane, destination, row['use_ns'], row['transfers'][1]['channel'] == destination)
    require(expected == row['check'] and row['hold'] == (expected['reason'] != 'release'), 'release mismatch')


def count(group, routes, completed):
    out = Counter(dict(total=0, matched_current=0, late=0, released=0, changed=0, stopped_change=0,
                       complete_service=0, complete_exercise=0, earlier_exercise_parts=0))
    for row in group:
        path = routes[row['operation']]
        truth = audit.eve_score.label(row['resource'], path[1])
        out['total'] += 1
        out['late'] += e.late(row)
        out['matched_current'] += int(not e.late(row) and row['result']['latest']['phase'] == truth)
        out['earlier_exercise_parts'] += path[:2].count('exercise')
        out['released'] += len(path) == 3
        out['changed'] += len(path) == 3 and path[2] != path[1]
        out['stopped_change'] += row['check']['reason'] == 'recipient_changed'
        who = completed[row['operation']]
        if who is not None:
            out['complete_' + who] += 1
    return dict(out)


def score(folder):
    import sys
    rows = audit.lines(folder / 'raw.jsonl')
    routes, completed = audit.verify_effect(folder, rows)
    audit.check_lookups(folder, rows)
    audit.validate(rows, audit.lines(folder / 'frozen.jsonl'), study=sys.modules[__name__])
    result = {}
    for variant in VARIANTS:
        group = [r for r in rows if r['comparison'] == variant]
        result[variant] = {'all': count(group, routes, completed)}
        for condition in CASES:
            result[variant][condition] = count([r for r in group if r['condition'] == condition], routes, completed)
    logs = sorted(folder.glob('*.jsonl'))
    require(len(logs) == 20, 'incomplete guest journals')
    return dict(plan=PLAN, sha256={p.name: run.digest(p.read_bytes()) for p in logs},
                transfers=sum(map(len, routes.values())), arms=result,
                delivery=audit.eve_score.times(r['received_ns']-r['start_ns'] for r in rows))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = score(args.folder)
    output = args.folder / 'summary.json'
    if args.verify:
        require(run.encode(result) == output.read_bytes(), 'archived summary mismatch')
    else:
        with output.open('xb') as f:
            f.write(run.encode(result))
    for variant in VARIANTS:
        print(variant, result['arms'][variant]['all'])
    print(result['delivery'])
