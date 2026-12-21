"""Audit disjoint policy executions against observed assembly, including partial objects."""
import argparse
from collections import Counter
from pathlib import Path

from ..evaluate import natural, require
from . import eve_effect as e, eve_score, eve_trial as trial, run
from .eve_journals import _UUID4
from .eve_effect_journals import verify_effect


def lines(path):
    return [run.parse(x) for x in path.read_bytes().splitlines()]


def check_lookups(folder, rows):
    challenges = {t['source']['nonce'] for row in rows for t in row['transfers']}
    for lane in (0, 1):
        for role in ('service', 'exercise'):
            log = lines(folder / f'{role}{lane}_lookups.jsonl')
            previous = count = 0
            for row in (r for r in rows if r['lane'] == lane):
                for i, t in enumerate(row['transfers']):
                    if t['channel'] == role:
                        require(previous <= t['sink']['local_ns'], 'lookup after next transfer')
                        previous = t['sink']['local_ns']
                    if i != 1 or not row['queries']:
                        continue
                    queries = [q for q in row['queries'] if q['channel'] == role]
                    require(len(queries) == 1 and count < len(log), 'missing receipt query')
                    query = queries[0]
                    challenge = query['challenge']
                    require(_UUID4.fullmatch(challenge) and challenge not in challenges, 'reused receipt challenge')
                    challenges.add(challenge)
                    reply = log[count]
                    count += 1
                    local = reply['local_ns']
                    expected = dict(lookup=t['source']['nonce'], challenge=challenge, role=role,
                                    record=t['sink'] if t['channel'] == role else None, local_ns=local, seq=count)
                    require(natural(local) and previous <= local and reply == expected
                            and type(reply['seq']) is int and query['reply'] == reply, 'requery journal mismatch')
                    previous = local
            require(count == len(log), 'unconsumed receipt query')


def validate(rows, frozen, *, study=None, forecast=None):
    profile = study or forecast or e
    require(len(rows) == len(frozen) == len(list(profile.schedule())) * 2, 'missing measurements')
    last = -1
    tasks, sessions = set(), set()
    domain = rows[0]['key'][4]
    for pair, (block, condition, resource, exercise, policy) in enumerate(profile.schedule()):
        comparison = policy if study is not None else None
        if study is not None:
            policy = 'retry'
        group = rows[2*pair:2*pair+2]
        start, session = group[0]['start_ns'], group[0]['session']
        require(session not in sessions and start > last, 'invalid session')
        sessions.add(session)
        for lane, row in enumerate(group):
            task, op = row['task'], row['operation']
            key = ['paired-reader', session, 'one', 'pages', domain, task]
            require(row['plan'] == profile.PLAN and row['pair'] == pair and row['block'] == block
                    and row['policy'] == policy and row['condition'] == condition and row['lane'] == lane
                    and row['session'] == session and row['resource'] == resource and row['start_ns'] == start
                    and row['key'] == key and task not in tasks, 'wrong plan or binding')
            tasks.add(task)
            ts = row['transfers']
            require(type(row['hold']) is bool and len(ts) == (2 if row['hold'] else 3),
                    'inconsistent release and transfer count')
            post = ('hold', 'use_ns') if study is None else ('hold', 'use_ns', 'check')
            prefix = {k: v for k, v in row.items() if k not in post}
            prefix['transfers'] = ts[:2]
            require(run.encode(prefix) == run.encode(frozen[2*pair+lane]), 'decision edited after freeze')
            for i, t in enumerate(ts, 1):
                require(trial.route(lane, exercise, condition, i) == t['channel'] == t['sink']['role'],
                        'unexpected recipient')
            asserted = ts[0]['channel']
            if condition == 'common':
                asserted = 'exercise' if asserted == 'service' else 'service'
            require(run.encode(row['batch']) == run.encode(trial.context(key, op, resource, asserted, start)),
                    'wrong registration')
            chain = [start, row['available_ns']]
            for t in ts[:2]:
                chain.extend(t[k] for k in ('started_ns', 'read_ns', 'sent_ns', 'arrived_ns'))
            initial = row['preliminary_ns']
            chain.append(initial)
            for q in row['queries']:
                chain.extend([q['asked_ns'], q['available_ns']])
            tick, use = row['tick_ns'], row['use_ns']
            if forecast is not None:
                pred = forecast.predict(policy, row['result'][e.selected(policy)]['phase'], e.late(row))
                require(pred == row['predictions'] and natural(row['forecast_ns'])
                        and row['received_ns'] <= row['forecast_ns'] < min(r['use_ns'] for r in group),
                        'prediction late or model changed')
            chain.extend([tick, row['issued_ns'], row['received_ns'], use])
            if not row['hold']:
                chain.extend(ts[2][k] for k in ('started_ns', 'read_ns', 'sent_ns', 'arrived_ns'))
            require(all(natural(t) for t in chain) and chain == sorted(chain) and
                    ts[1]['started_ns'] >= start + 200*e.MS and initial >= start + 300*e.MS
                    and tick >= start + 350*e.MS and use >= start + 550*e.MS
                    and max(x['transfers'][1]['arrived_ns'] for x in group) < initial
                    and max(x['received_ns'] for x in group) < use, 'clock or availability violation')
            last = max(last, chain[-1])
            visible = e.visible(group, lane)
            candidate = e.assess(row, visible, initial)['latest']
            repeat = policy == 'retry' and candidate['phase'] is None
            require(candidate == row['provisional'] and len(row['queries']) == (2 if repeat else 0),
                    'incorrect preliminary response or requery')
            replies = e.messages(row, row['queries']) if repeat else None
            require(run.encode(e.assess(row, visible, tick, replies)) == run.encode(row['result']),
                    'incorrect final response')
            if study is None:
                require(e.hold_fixture(row, use) == row['hold'], 'incorrect final release')
            else:
                study.check_release(group, lane, comparison, trial.route(lane, exercise, condition, 3))


def summary(rows, routes, completed):
    c = Counter(dict(correct=0, wrong=0, unknown=0, late=0, false_alarm=0, missed_exercise=0,
                     held=0, queried=0, restored=0, service=0, exercise=0, complete_service=0,
                     complete_exercise=0, expired_at_use=0))
    for row in rows:
        path = routes[row['operation']]
        truth = eve_score.label(row['resource'], path[1])
        answer = row['result'][e.selected(row['policy'])]
        phase = answer['phase']
        status = ('late' if e.late(row) else 'unknown' if phase is None else
                  'correct' if phase == truth else 'wrong')
        c[status] += 1
        c['expired_at_use'] += int(phase is not None and row['use_ns'] >= answer['valid_until_ns'])
        c['false_alarm'] += int(truth == 'q0' and status == 'wrong')
        c['missed_exercise'] += int(truth != 'q0' and status != 'correct')
        c['queried'] += int(bool(row['queries']))
        c['restored'] += int(bool(row['queries']) and status == 'correct')
        c['held'] += row['hold']
        c[path[0]] += 1
        who = completed[row['operation']]
        if who is not None:
            require(who == path[0], 'complete object outside first receiver')
            c['complete_' + who] += 1
    return dict(c)


def score(folder):
    rows = lines(folder / 'raw.jsonl')
    routes, completed = verify_effect(folder, rows)
    check_lookups(folder, rows)
    validate(rows, lines(folder / 'frozen.jsonl'))
    results = {}
    paired = {}
    times = {}
    for policy in e.POLICIES:
        arm = [r for r in rows if r['policy'] == policy]
        results[policy] = {'all': summary(arm, routes, completed)}
        times[policy] = eve_score.times(r['received_ns']-r['start_ns'] for r in arm)
        for cond in e.CONDITIONS:
            results[policy][cond] = summary([r for r in arm if r['condition'] == cond], routes, completed)
        for r in arm:
            k = r['block'], r['condition'], r['resource'], r['lane'], routes[r['operation']][0]
            paired.setdefault(k, {})[policy] = completed[r['operation']] is not None
    require(len(paired) == 64 and all(len(p) == 4 for p in paired.values()), 'not matched across policies')
    diff = {}
    for prev, curr in [('control', name) for name in e.POLICIES[1:]] + [('latest', 'retry')]:
        changes = {}
        for role in ('service', 'exercise'):
            counts = Counter((p[prev], p[curr]) for k, p in paired.items() if k[-1] == role)
            changes[role] = dict(gained=counts[False, True], lost=counts[True, False],
                                 both=counts[True, True], neither=counts[False, False])
        diff[prev + '_to_' + curr] = changes
    files = sorted(folder.glob('*.jsonl'))
    require(len(files) == 20, 'expected twenty raw streams')
    return dict(plan=e.PLAN, sha256={p.name: run.digest(p.read_bytes()) for p in files},
                operations=len(rows), transfers=sum(map(len, routes.values())), by_policy=results,
                paired=diff, consumer_time=times, lookup_time=eve_score.times(
                    r['queries'][-1]['available_ns'] - r['queries'][0]['asked_ns'] for r in rows if r['queries']))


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
    for name in e.POLICIES:
        print(name, result['by_policy'][name]['all'])
    print(result['paired']['latest_to_retry'])
