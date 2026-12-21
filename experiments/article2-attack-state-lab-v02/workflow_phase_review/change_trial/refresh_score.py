"""Reconstruct the live receipt order, verify the use instant and score all planned slots."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from ..evaluate import binding, binding_fields, natural, parse, require
from ..lab03_bridge import diagnose_task
from ..task_receiver import decision_digest
from . import refresh as experiment, run


ARMS = ('carry', 'fixed_expiry', 'latest', 'owner')
FIELDS = ('active', 'ended', 'missing', 'right', 'wrong', 'unknown', 'changed',
          'changed_right', 'changed_wrong', 'changed_unknown', 'passed_after_end',
          'old_operation', 'ordinary_as_incident', 'incident_as_ordinary')


def single(row, ack, cfg, now):
    states = diagnose_task(row, enrollment=cfg, receipt=ack, now_ns=now)['diagnostic_states']
    return states[0] if states else None


def adjudicate(record, *, make_events=experiment.messages):
    cfg, _, rows, doc, pending = run.validate_lane(
        record, sources=experiment.SOURCES, make_events=make_events,
        start_offset_ns=record['offset_ms'] * run.MS)
    require(doc['source_id'] == 'receiver' and doc['profile'] == 'Lab02-phase-receiver/2',
            'changed receiver')
    ledger = record['ledger']
    phases = ('q0', 'q3', 'q5') if record['assignment'] == 'exercise' else ('q0',) * 3

    def operation(t):
        return next((i for i, op in enumerate(ledger) if op['start_ns'] <= t < op['end_ns']), None)

    order = [(op['start_order'], op['start_ns']) for op in ledger]
    if make_events is not experiment.messages:
        order.extend((op['admission']['order'], op['admission']['available_ns'])
                     for op in ledger if op.get('admission') is not None)
    order.append((ledger[-1]['end_order'], ledger[-1]['end_ns']))
    observed = {}
    last_tick = last_arrival = last_issue = last_order = -1
    for row, ack, taken in zip(rows, doc['receipts'], record['accepted'], strict=True):
        tick, ack_ns, seq = row['tick_ns'], ack['received_ns'], taken['order']
        require(last_tick < tick == taken['tick_ns'] and last_arrival <= ack_ns <= taken['available_ns']
                and row['issued_ns'] >= last_issue and seq > last_order
                and taken['decision_sha256'] == ack['decision_sha256'] == decision_digest(row),
                'unverified publication')
        single(row, ack, cfg, ack_ns)
        observed[tick] = row, ack, seq
        order.append((seq, taken['available_ns']))
        last_tick, last_arrival, last_issue, last_order = tick, ack_ns, row['issued_ns'], seq

    checks = record['checks']
    slots = [cfg['origin_ns'] + j * run.PERIOD for j in range(1, experiment.SLOTS + 1)]
    require([item['initial_tick_ns'] for item in checks] == [t for t in slots if t in observed],
            'missing or repeated request')
    order.extend((item['order'], item['checked_ns']) for item in checks)
    seqs, times = zip(*sorted(order))
    require(all(natural(t) for t in seqs + times) and list(seqs) == list(range(1, len(order)+1))
            and list(times) == sorted(times), 'inconsistent owner clock')
    require([op['start_order'] for op in ledger] == sorted(op['start_order'] for op in ledger)
            and ledger[-1]['end_order'] > ledger[-1]['start_order'], 'reversed operation')
    for item in checks:
        tick, now, seq = item['initial_tick_ns'], item['checked_ns'], item['order']
        initial, first_ack, first_seq = observed[tick]
        require(first_seq < seq and now >= first_ack['received_ns'] + experiment.WAIT,
                'earlier than receipt plus wait')
        newest = max(t for t, (_, _, q) in observed.items() if q < seq)
        row, ack, _ = observed[newest]
        require(item['latest_tick_ns'] == newest and item['decision_sha256'] == decision_digest(row)
                and item['automatic_defender_action_authorized'] is False, 'unmatched snapshot')
        active = [i for i, op in enumerate(ledger) if op['start_order'] < seq]
        current = active[-1] if active and seq < ledger[-1]['end_order'] else None
        boundary_tie = any(now in (op['start_ns'], op['end_ns']) for op in ledger)
        require(current == operation(now) or boundary_tie, 'times differ from serialized order')
        start = operation(tick)
        require(item['operation_version'] == sum(op['start_order'] < seq for op in ledger),
                'owner order mismatch')
        stream = single(row, ack, cfg, now)
        owned = None
        if current is not None:
            op = ledger[current]
            refs = {event['evidence_id'] for event in make_events(
                binding_fields(binding(cfg, task_bound=True)), record['assignment'], record['condition'],
                current, op['start_ns'], op['operation_id'])}
            if op['start_ns'] < newest and refs.issuperset(row['evidence_ids']):
                owned = stream
        require(item['stream_phase'] == stream and item['owner_phase'] == owned,
                'recorded phase differs from independent replay')
        carried = single(initial, first_ack, cfg, first_ack['received_ns'])
        fixed = single(initial, first_ack, cfg, now)
        yield dict(values=dict(carry=carried, fixed_expiry=fixed, latest=stream, owner=owned),
                   truth=phases[current] if current is not None else None,
                   changed=current is not None and start is not None and phases[start] != phases[current],
                   old=dict(carry=start != current, fixed_expiry=start != current,
                            latest=operation(newest) != current, owner=False),
                   check_delay_ns=now-first_ack['received_ns'], latest_age_ns=now-ack['received_ns'],
                   latest_tick_age_ns=now-newest, tick_to_use_ns=now-tick,
                   boundary_tie=boundary_tie, reason=item['status'])


def account(counters, item):
    for arm, counts in counters.items():
        counts['planned'] += 1
        if item is None:
            counts['missing'] += 1
            continue
        truth = item['truth']
        point = item['values'][arm]
        if truth is None:
            counts['ended'] += 1
            counts['passed_after_end'] += point is not None
            continue
        counts['active'] += 1
        outcome = 'unknown' if point is None else 'right' if point == truth else 'wrong'
        counts[outcome] += 1
        counts['old_operation'] += point is not None and item['old'][arm]
        counts['ordinary_as_incident'] += truth == 'q0' and point not in (None, 'q0')
        counts['incident_as_ordinary'] += truth != 'q0' and point == 'q0'
        if item['changed']:
            counts['changed'] += 1
            counts['changed_' + outcome] += 1


def summarize(raw):
    records = [parse(line) for line in raw.splitlines()]
    schedule = list(experiment.schedule())
    require(len(records) == 2 * len(schedule), 'incomplete paired series')
    totals = defaultdict(lambda: {arm: Counter({f: 0 for f in FIELDS}) for arm in ARMS})
    delays = defaultdict(list)
    identities, sessions, reasons = set(), set(), Counter()
    received = 0
    boundary_ties = 0
    by_task = []
    for i, record in enumerate(records):
        pair = i // 2
        condition, offset = schedule[pair]
        assignment = run.ASSIGNMENTS[i % 2]
        require('failed' not in record and record['plan'] == experiment.PLAN and record['pair'] == pair
                and record['condition'] == condition and record['offset_ms'] == offset
                and record['assignment'] == assignment, 'changed design or failed lane')
        cfg = parse(record['files']['config.json'])
        if i % 2 == 0:
            previous = cfg
            require(cfg['binding'][1] not in sessions, 'session reused')
            sessions.add(cfg['binding'][1])
        else:
            require(previous['binding'] == cfg['binding'] and previous['origin_ns'] == cfg['origin_ns'],
                    'unmatched pair')
        for token in [cfg['task_id'], *(op['operation_id'] for op in record['ledger'])]:
            require(token not in identities, 'reused task or operation')
            identities.add(token)
        received += len(record['accepted'])
        done = list(adjudicate(record))
        matched = Counter()
        for item in done:
            boundary_ties += item['boundary_tie']
            reasons[item['reason']] += 1
            for field in ('check_delay_ns', 'latest_age_ns', 'latest_tick_age_ns', 'tick_to_use_ns'):
                delays[field].append(item[field])
            if item['truth'] is not None:
                matched['jointly_right'] += item['values']['owner'] == item['truth'] == item['values']['latest']
                for x, y in (('owner', 'latest'), ('latest', 'owner')):
                    matched[x + '_only_right'] += item['values'][x] == item['truth'] != item['values'][y]
        by_task.append(dict(pair=pair, assignment=assignment, checked=len(done), paired=matched))
        for item in done + [None] * (experiment.SLOTS - len(done)):
            for name in ('all', condition, condition + '_' + assignment, condition + '_' + str(offset)):
                account(totals[name], item)
    for group in totals.values():
        for arm in group.values():
            require(arm['planned'] == arm['missing'] + arm['ended'] + arm['active']
                    and arm['active'] == arm['right'] + arm['unknown'] + arm['wrong']
                    and arm['changed'] == arm['changed_right'] + arm['changed_unknown']
                    + arm['changed_wrong'], 'denominator error')
    return dict(plan=experiment.PLAN, raw_sha256=run.digest(raw), tasks=len(records),
                received=received, owner_status=reasons, groups=totals, paired_tasks=by_task,
                use_on_boundary=boundary_ties,
                times={k: dict(n=len(v), min_ns=min(v), max_ns=max(v)) for k, v in delays.items()},
                scope='Same registered tasks and use instants. Scripted purpose. No external labels or actuation.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    report = summarize((args.folder / 'raw.jsonl').read_bytes())
    output = args.folder / 'results.json'
    if args.verify:
        require(report == parse(output.read_bytes()), 'changed results')
    else:
        with output.open('xb') as f:
            f.write((json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + chr(10)).encode())
    print(report['raw_sha256'], report['received'], report['owner_status'], report['times'])
    for name in ('all', *experiment.CONDITIONS):
        for arm in ARMS:
            print(name, arm, dict(report['groups'][name][arm]))
