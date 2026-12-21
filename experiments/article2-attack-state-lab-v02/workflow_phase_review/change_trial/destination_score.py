"""Audit the sealed use-time decisions against independently recorded local deliveries."""
import argparse
from collections import Counter, defaultdict
from itertools import combinations
import json
from pathlib import Path
from random import Random

from ..evaluate import binding, binding_fields, names, natural, parse, require
from . import destination, refresh, refresh_score, run


ARMS = ('owner', 'required', 'confirmed')
OUTCOMES = ('right', 'wrong', 'unknown')
FIELDS = (*refresh_score.FIELDS, 'planned', 'before_start', 'unknown_destination', 'issued_without_truth')
EXPECTED = {'q0': 'service', 'q3': 'exercise', 'q5': 'exercise'}


def receipts(logs, sealed):
    """Treat the receiving process as the source of the route, never the assignment."""
    index = {}
    for route in destination.ROUTES:
        last = -1
        for line in logs[route].splitlines():
            ack = parse(line)
            require(set(ack) == {'binding', 'task_id', 'operation_id', 'kind', 'received_ns', 'sha256'}
                    and ack['kind'] in ('first', 'final') and names([ack['operation_id']])
                    and natural(ack['received_ns']) and last <= ack['received_ns'] <= sealed,
                    'bad destination record or clock')
            last = ack['received_ns']
            key = binding(ack, task_bound=True), ack['operation_id'], ack['kind']
            require(key not in index, 'duplicate destination receipt')
            index[key] = dict(route=route, **ack)
    return index


def label(route, resource):
    if route is None:
        return None
    if route == 'service':
        return 'q0'
    require(route == 'exercise' and resource in ('directory', 'file'), 'unknown receiver or resource')
    return 'q3' if resource == 'directory' else 'q5'


def audit_operation(index, key, op, stop_order, condition):
    token = op['operation_id']
    first = index.pop((key, token, 'first'), None)
    final = index.pop((key, token, 'final'), None)
    admission = op['admission']
    parts = ([f'part{i}'.encode() for i in range(3)] if op['resource'] == 'directory'
             else [run.PAYLOAD[i*64:(i+1)*64] for i in range(3)])
    if first:
        require(first['received_ns'] >= op['units'][0]['finished_ns']
                and first['sha256'] == run.digest(parts[0]), 'incorrect first delivery')
    if final:
        require(final['received_ns'] >= op['end_ns'] and final['sha256'] == run.digest(b''.join(parts)),
                'incorrect final delivery')
    require((admission is None) == (condition == 'no_confirmation'), 'unexpected admission state')
    if admission is not None:
        require(first and admission == dict(order=admission['order'], available_ns=admission['available_ns'],
                    operation_id=token, route=first['route'], received_ns=first['received_ns'], sha256=first['sha256'])
                and natural(admission['order']) and op['start_order'] < admission['order'] < stop_order
                and natural(admission['available_ns'])
                and first['received_ns'] <= admission['available_ns'] <= op['end_ns'],
                'unmatched or mistimed admission')
    return first, final


def dependencies(row):
    """Reconstruct the dependency set independently of TaskRefresh.required_references."""
    context, work = row['context_only_evidence_ids'], row['work_evidence_ids']
    evidence = set(row['evidence_ids'])
    if (row['work_evidence_used'] is False and row['phases'] == row['context_only_phases']
            and names(context) and context and names(work)
            and evidence - set(context) == set(work) and set(context) <= evidence):
        return set(context)
    return evidence


def check_use(check, row, active, refs):
    admission = active['admission'] if active is not None else None
    if admission is not None and admission['order'] >= check['order']:
        admission = None
    order = admission['order'] if admission else None
    require(check['confirmation_order'] == order and (order is None or natural(check['confirmation_order'])),
            'future, missing or transferred confirmation')
    required = confirmed = None
    if active and active['start_ns'] < row['tick_ns'] and dependencies(row) <= refs:
        required = check['stream_phase']  # independently reconstructed by refresh_score.adjudicate
        if admission and EXPECTED.get(required) == admission['route']:
            confirmed = required
    require(check['required_phase'] == required and check['confirmed_phase'] == confirmed,
            'consumer phase differs from causal reconstruction')
    return dict(owner=check['owner_phase'], required=required, confirmed=confirmed)


def classify(values, truth, status):
    if status != 'active':
        return {arm: status if point is None else status + '_issued' for arm, point in values.items()}
    return {arm: 'unknown' if value is None else 'right' if value == truth else 'wrong'
            for arm, value in values.items()}


def account(counts, outcome, status, truth, value, changed, *, old=False):
    counts['planned'] += 1
    counts[status] += 1
    if status == 'active':
        counts[outcome] += 1
        counts['old_operation'] += old and value is not None
        counts['ordinary_as_incident'] += truth == 'q0' and outcome == 'wrong'
        counts['incident_as_ordinary'] += truth != 'q0' and value == 'q0'
        if changed:
            counts['changed'] += 1
            counts['changed_' + outcome] += 1
    elif status == 'ended':
        counts['passed_after_end'] += value is not None
    elif status == 'unknown_destination':
        counts['issued_without_truth'] += value is not None


def summary():
    return {arm: Counter({k: 0 for k in FIELDS}) for arm in ARMS}


def times(samples):
    ordered = sorted(samples)
    n = len(ordered)
    return dict(n=n, min_ns=ordered[0], max_ns=ordered[-1],
                median_bracket_ns=[ordered[(n-1)//2], ordered[n//2]]) if n else dict(n=0)


def summarize(raw, freeze, logs):
    sealed = freeze['sealed_ns']
    require(set(freeze) == {'raw_sha256', 'sealed_ns'} and natural(sealed)
            and freeze['raw_sha256'] == run.digest(raw), 'unsealed decisions')
    index = receipts(logs, sealed)
    schedule = list(destination.schedule())
    records = [parse(line) for line in raw.splitlines()]
    require(len(records) == 2 * len(schedule) == 60, 'incomplete paired series')
    rng = Random(6215131)
    sessions, tokens, clocks = set(), set(), set()
    groups = defaultdict(summary)
    pairs = defaultdict(lambda: defaultdict(Counter))
    operations = defaultdict(Counter)
    delays = defaultdict(lambda: defaultdict(list))
    strata = defaultdict(dict)
    received = checked = boundary = 0
    for i, record in enumerate(records):
        pair = i // 2
        condition, offset = schedule[pair]
        if i % 2 == 0:
            assignments = list(run.ASSIGNMENTS)
            rng.shuffle(assignments)
        assignment = assignments[i % 2]
        require('failed' not in record and record['plan'] == destination.PLAN and record['pair'] == pair
                and record['assignment'] == assignment and record['condition'] == condition
                and record['offset_ms'] == offset, 'changed design or failed lane')
        cfg = parse(record['files']['config.json'])
        key = binding(cfg, task_bound=True)
        clocks.add(key[4])
        if i % 2 == 0:
            previous = cfg
            require(key[1] not in sessions, 'reused session')
            sessions.add(key[1])
        else:
            require(previous['binding'] == cfg['binding'] and previous['origin_ns'] == cfg['origin_ns'],
                    'unmatched parallel tasks')
        ledger = record['ledger']
        for token in [key[-1], *(op['operation_id'] for op in ledger)]:
            require(names([token]) and token not in tokens, 'invalid or repeated task or operation ID')
            tokens.add(token)
        replay = list(refresh_score.adjudicate(record, make_events=destination.messages))
        rows = {r['tick_ns']: r for r in map(parse, record['files']['output/predictions.jsonl'].splitlines())}
        require(ledger[-1]['end_ns'] <= sealed
                and all(a['available_ns'] <= sealed for a in record['accepted'])
                and all(c['checked_ns'] <= sealed for c in record['checks']), 'decision after freeze')
        received += len(record['accepted'])
        checked += len(replay)
        labels, references = [], []
        group_names = ('all', condition, f'{condition}_{offset}', f'{condition}_{assignment}')
        for j, op in enumerate(ledger):
            stop = ledger[j+1]['start_order'] if j+1 < len(ledger) else op['end_order']
            first, final = audit_operation(index, key, op, stop, condition)
            a, b = (r['route'] if r else None for r in (first, final))
            labels.append(label(b, op['resource']))
            events = destination.messages(binding_fields(key), assignment, condition, j,
                                          op['start_ns'], op['operation_id'])
            references.append({e['evidence_id'] for e in events})
            for name in group_names:
                counts = operations[name]
                counts['operations'] += 1
                counts['missing_first'] += a is None
                counts['missing_final'] += b is None
                counts['both_received'] += bool(a and b)
                counts['same_route'] += bool(a and a == b)
                counts['changed_route'] += bool(a and b and a != b)
                counts['admitted'] += op['admission'] is not None
                if op['admission']:
                    available = op['admission']['available_ns']
                    delays[name]['receipt_to_admission'].append(available - first['received_ns'])
                    delays[name]['start_to_admission'].append(available - op['start_ns'])
                if final:
                    delays[name]['end_to_final'].append(final['received_ns'] - op['end_ns'])
        uses = {c['initial_tick_ns']: (c, item) for c, item in zip(record['checks'], replay, strict=True)}
        for slot in range(1, refresh.SLOTS + 1):
            tick = cfg['origin_ns'] + slot * run.PERIOD
            status, truth, changed, old = 'missing', None, False, False
            values = dict.fromkeys(ARMS)
            if tick in uses:
                check, item = uses[tick]
                boundary += item['boundary_tie']
                order = check['order']
                j = next((k for k, op in enumerate(ledger) if op['start_order'] < order <
                          (ledger[k+1]['start_order'] if k+1 < len(ledger) else op['end_order'])), None)
                initial = next((k for k, op in enumerate(ledger)
                                if op['start_ns'] <= tick < op['end_ns']), None)
                values = check_use(check, rows[check['latest_tick_ns']], ledger[j] if j is not None else None,
                                   references[j] if j is not None else set())
                if j is None:
                    status = 'ended' if order > ledger[-1]['end_order'] else 'before_start'
                else:
                    truth = labels[j]
                    status = 'active' if truth else 'unknown_destination'
                    changed = bool(truth and initial is not None and labels[initial] and labels[initial] != truth)
                    old = not ledger[j]['start_ns'] <= check['latest_tick_ns'] < ledger[j]['end_ns']
                for name in group_names:
                    for field in ('check_delay_ns', 'latest_age_ns', 'latest_tick_age_ns', 'tick_to_use_ns'):
                        delays[name][field].append(item[field])
            outcomes = classify(values, truth, status)
            for name in group_names:
                for arm in ARMS:
                    account(groups[name][arm], outcomes[arm], status, truth, values[arm], changed, old=old)
                for x, y in combinations(ARMS, 2):
                    pairs[name][x + '_vs_' + y][outcomes[x] + '->' + outcomes[y]] += 1
            strata[pair // 10, offset, assignment, slot][condition] = outcomes
    require(not index and len(clocks) == 1, 'foreign delivery or clock')
    for group in groups.values():
        for counts in group.values():
            require(counts['planned'] == sum(counts[k] for k in
                    ('missing', 'ended', 'before_start', 'active', 'unknown_destination'))
                    and counts['active'] == sum(counts[k] for k in OUTCOMES)
                    and counts['changed'] == sum(counts['changed_' + k] for k in OUTCOMES), 'bad denominator')
    matched = defaultdict(lambda: defaultdict(Counter))
    for block in strata.values():
        require(set(block) == set(destination.CONDITIONS), 'incomplete matched conditions')
        for x, y in combinations(destination.CONDITIONS, 2):
            for arm in ARMS:
                matched[x + '_vs_' + y][arm][block[x][arm] + '->' + block[y][arm]] += 1
    return dict(plan=destination.PLAN, freeze=freeze,
                receipt_sha256={k: run.digest(v) for k, v in logs.items()},
                sessions=len(sessions), tasks=len(records), received=received, checked=checked,
                use_on_boundary=boundary, operations=operations, groups=groups, paired_arms=pairs,
                matched_conditions=matched,
                times={g: {k: times(v) for k, v in fields.items()} for g, fields in delays.items()},
                scope='Final local delivery labels. Conditions matched by block, offset, assignment and slot '
                      'across sessions. Repeated observations, no production attack or intervention.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    root = args.folder
    raw = (root / 'raw.jsonl').read_bytes()
    freeze = parse((root / 'freeze.json').read_bytes())
    require(freeze['raw_sha256'] == run.digest(raw), 'changed sealed decisions')
    report = summarize(raw, freeze, {k: (root / (k + '.jsonl')).read_bytes() for k in destination.ROUTES})
    output = root / 'results.json'
    if args.verify:
        require(report == parse(output.read_bytes()), 'changed results')
    else:
        with output.open('xb') as f:
            f.write((json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + chr(10)).encode())
    print(report['sessions'], report['tasks'], report['received'], report['checked'])
    for name in ('all', *destination.CONDITIONS):
        for arm in ARMS:
            print(name, arm, dict(report['groups'][name][arm]))
