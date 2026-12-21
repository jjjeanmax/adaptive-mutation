"""Reproduce answers, reconcile the six guest journals and score paired diagnostics."""
import argparse
from collections import Counter
from pathlib import Path
from statistics import median

from . import eve_trial as trial, run
from .eve_journals import verify_journals
from ..evaluate import natural, require


def read(folder):
    def records(name):
        return [run.parse(line) for line in (folder / name).read_bytes().splitlines()]

    raw, frozen = records('raw.jsonl'), records('frozen.jsonl')
    require(len(raw) == len(frozen) == len(list(trial.schedule())) * 2, 'incomplete trial')
    for row, decision in zip(raw, frozen, strict=True):
        require(run.encode(dict(row, transfers=row['transfers'][:2])) == run.encode(decision),
                'post-decision change to frozen inputs or outputs')
    return raw


def validate(rows):
    tasks, sessions, last = set(), set(), 0
    domain = rows[0]['key'][4]
    for pair, (condition, resource, exercise) in enumerate(trial.schedule()):
        group = rows[2*pair:2*pair+2]
        start, session = group[0]['start_ns'], group[0]['session']
        require(session not in sessions and start > last, 'reused session or concurrent pairs')
        sessions.add(session)
        for lane, row in enumerate(group):
            task, token = row['task'], row['operation']
            key = ('paired-reader', session, 'one', 'pages', domain, task)
            require(row['plan'] == trial.PLAN and row['pair'] == pair and row['session'] == session
                    and row['key'] == list(key) and row['start_ns'] == start and row['lane'] == lane
                    and row['condition'] == condition and row['resource'] == resource
                    and task not in tasks, 'wrong schedule, identity or resource')
            tasks.add(task)
            ts = row['transfers']
            for part, t in enumerate(ts, 1):
                require(trial.route(lane, exercise, condition, part) == t['channel'] == t['sink']['role'],
                        'transfer departed from plan')
            claim = ts[0]['channel']
            if condition == 'common':
                claim = 'service' if claim == 'exercise' else 'exercise'
            expected = trial.context(key, token, resource, claim, start)
            require(run.encode(row['batch']) == run.encode(expected), 'registration or census mismatch')
            chain = [start, row['available_ns']]
            for part, t in enumerate(ts, 1):
                if part == 3:
                    chain.extend([row['tick_ns'], row['issued_ns'], row['received_ns']])
                chain.extend(t[f] for f in ('started_ns', 'read_ns', 'sent_ns', 'arrived_ns'))
            require(all(natural(t) for t in chain) and chain == sorted(chain) and
                    ts[1]['started_ns'] >= start + 200 * trial.MS and
                    row['tick_ns'] >= start + 350 * trial.MS and
                    ts[2]['started_ns'] >= start + 550 * trial.MS, 'invalid measurement times')
            require(max(other['transfers'][1]['arrived_ns'] for other in group) < row['tick_ns']
                    and row['received_ns'] < min(other['transfers'][2]['started_ns'] for other in group),
                    'non-causal comparison')
            replay = trial.decide(key, row['batch'], row['available_ns'], token, resource,
                                  trial.inputs(group, lane), row['tick_ns'])
            require(run.encode(replay) == run.encode(row['result']), 'decision replay failed')
            last = max(last, ts[2]['arrived_ns'])


def label(resource, role):
    if role == 'service':
        return 'q0'
    return 'q3' if resource == 'directory' else 'q5'


def outcome(row, method, truth):
    result = row['result']['methods'][method]
    received = row['received_ns']
    if (received >= row['start_ns'] + trial.BUDGET or
            (result['phase'] is not None and received >= result['valid_until_ns'])):
        return 'late'
    if result['phase'] is None:
        return 'unknown'
    return 'correct' if result['phase'] == truth else 'wrong'


def counts(rows, routes, part, method):
    out = Counter(dict(correct=0, wrong=0, unknown=0, late=0, routine=0, false_alarm=0,
                       exercise=0, missed_exercise=0))
    for row in rows:
        ground = label(row['resource'], routes[row['operation']][part-1])
        status = outcome(row, method, ground)
        out[status] += 1
        if ground == 'q0':
            out['routine'] += 1
            out['false_alarm'] += int(status == 'wrong')
        else:
            out['exercise'] += 1
            out['missed_exercise'] += int(status != 'correct')
    return dict(out)


def times(values):
    data = sorted(values)
    return dict(min_ns=data[0], median_ns=median(data), max_ns=data[-1])


def score(folder):
    rows = read(folder)
    routes = verify_journals(folder, rows)
    validate(rows)
    groups = {'all': rows}
    for cond in trial.CONDITIONS:
        groups[cond] = [row for row in rows if row['condition'] == cond]
    results = {}
    for part, name in ((2, 'current'), (3, 'last')):
        results[name] = {cond: {method: counts(group, routes, part, method) for method in trial.METHODS}
                         for cond, group in groups.items()}
    files = sorted(folder.glob('*.jsonl'))
    require(len(files) == 8, 'expected six peer files and two coordinator logs')
    return dict(plan=trial.PLAN, sha256={p.name: run.digest(p.read_bytes()) for p in files},
                operations=len(rows), transfers=len(rows)*3,
                latest_status=dict(Counter(r['result']['methods']['latest']['status'] for r in rows)),
                time_to_consumer=times(r['received_ns']-r['start_ns'] for r in rows),
                decision_to_consumer=times(r['received_ns']-r['tick_ns'] for r in rows),
                receipt_round_trip=times(t['arrived_ns']-t['sent_ns'] for r in rows for t in r['transfers']),
                **results)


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
    print(result['current']['all'])
    print(result['latest_status'])
    print(result['time_to_consumer'])
