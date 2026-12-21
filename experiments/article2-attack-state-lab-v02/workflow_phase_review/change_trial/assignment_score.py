"""Replay the two assignment arms, then open the independent local delivery logs."""
import argparse
from collections import Counter, defaultdict
from functools import partial
import json
from pathlib import Path
from types import SimpleNamespace

from ..evaluate import binding, binding_fields, names, natural, parse, require
from ..task_refresh import TaskRefresh
from . import assignment, destination, destination_score, refresh, run


ARMS = ('unbound', 'strict')
LIMIT = 40 * run.MS
FIELDS = ('ticks', 'missing', 'outside', 'unknown_destination', 'known', 'right', 'wrong', 'unknown',
          'excluded', 'timely_right', 'late_right', 'foreign_reference', 'false_link', 'timely_right_linked',
          'operations', 'operations_timely', 'operations_wrong', 'operations_false_link',
          'tasks', 'tasks_wrong', 'tasks_false_link', 'tasks_excluded', 'ordinary_as_incident',
          'incident_as_ordinary', 'uses', 'use_missing', 'use_before_start', 'use_ended', 'after_end',
          'use_unknown_destination', 'use_active', 'use_right', 'use_wrong', 'use_unknown', 'use_false_link',
          'use_changed', 'use_changed_right', 'use_changed_wrong', 'use_changed_unknown', 'tasks_use_wrong')


def at(ledger, stamp):
    return next((i for i, op in enumerate(ledger) if op['start_ns'] <= stamp < op['end_ns']), None)


def physical_labels(index, key, ledger):
    labels = []
    for op in ledger:
        receipt = index.pop((key, op['operation_id'], 'final'), None)
        if receipt is None:
            labels.append(None)
            continue
        data = run.PAYLOAD if op['resource'] == 'file' else b'part0part1part2'
        require(receipt['received_ns'] >= op['end_ns'] and receipt['sha256'] == run.digest(data),
                'receipt before completion or wrong result bytes')
        labels.append(destination_score.label(receipt['route'], op['resource']))
    return labels


def replay(record, peer, sealed):
    """Check registered stream reconstruction and the exact serialized order at the owner."""
    build = partial(assignment.messages, peer_tokens=[op['operation_id'] for op in peer['ledger']])
    cfg = parse(record['files']['config.json'])
    grid, inputs, rows, doc, pending = run.validate_lane(
        record, sources=assignment.SOURCES, make_events=build, start_offset_ns=record['offset_ms'] * run.MS)
    require(doc['source_id'] == 'receiver' and doc['profile'] == 'Lab02-phase-receiver/2',
            'changed receiver')
    ledger = record['ledger']
    events, refs = [], {}
    for i, op in enumerate(ledger):
        batch = build(binding_fields(binding(cfg, task_bound=True)), record['assignment'], record['condition'],
                      i, op['start_ns'], op['operation_id'], include_hidden=True)
        registration, bound = op['registration'], op['bound']
        require(batch[-1] == registration and op['start_order'] < bound['order']
                and op['start_ns'] <= bound['available_ns'] <= op['units'][0]['finished_ns'],
                'wrong owner registration')
        ids = [e['evidence_id'] for e in batch]
        events.append((op['start_order'], op['start_ns'], 'start', (op, ids)))
        events.append((bound['order'], bound['available_ns'], 'bind', op))
        for event in batch:
            ref, body = event['evidence_id'], event['body']
            require(ref not in refs, 'reference reused by another operation')
            refs[ref] = i, body
            if ref in inputs:
                arrival = inputs[ref]['available_ns']
                require(arrival >= bound['available_ns'], 'input predates registration')
                if i and record['condition'] == 'delayed' and event is batch[-1]:
                    require(arrival >= op['start_ns'] + 120 * run.MS, 'registration not delayed')
    events.append((ledger[-1]['end_order'], ledger[-1]['end_ns'], 'finish', None))
    observed = {}
    previous = -1
    for row, ack, taken in zip(rows, doc['receipts'], record['accepted'], strict=True):
        tick = row['tick_ns']
        require(tick > previous and ack['received_ns'] <= taken['available_ns'], 'reordered or future receipt')
        previous = tick
        observed[tick] = row, ack, taken
        events.append((taken['order'], taken['available_ns'], 'accept', (row, ack, taken)))
        for view in (row, row['unbound']):
            require(all(ref in inputs and inputs[ref]['available_ns'] < tick for ref in view['evidence_ids']),
                    'noncausal evidence')
    slots = [grid['origin_ns'] + j * run.PERIOD for j in range(1, refresh.SLOTS + 1)]
    checks = record['checks']
    require([c['initial_tick_ns'] for c in checks] == [t for t in slots if t in observed],
            'missing or repeated request')
    last_order = -1
    for check in checks:
        _, initial, accepted = observed[check['initial_tick_ns']]
        require(check['checked_ns'] >= initial['received_ns'] + refresh.WAIT
                and check['order'] > max(last_order, accepted['order'])
                and check['automatic_defender_action_authorized'] is False,
                'invalid use time or actuation')
        last_order = check['order']
        events.append((check['order'], check['checked_ns'], 'use', check))
    clock = SimpleNamespace(domain=grid['binding'][4], now_ns=lambda: stamp)
    owner = TaskRefresh(cfg, clock)
    uses = {}
    current = None
    for n, (seq, stamp, kind, value) in enumerate(sorted(events, key=lambda x: x[0]), 1):
        require(natural(seq) and seq == n and natural(stamp) and stamp <= sealed, 'bad order or unsealed event')
        if kind == 'start':
            op, ids = value
            current = op['registration']['body']['operation_version'] - 1
            require(owner.advance(ids, operation_id=op['operation_id']) == (stamp, seq), 'start mismatch')
        elif kind == 'finish':
            require(owner.finish() == (stamp, seq), 'end mismatch')
            current = None
        elif kind == 'bind':
            reg = value['registration']
            require(owner.bind_assignment(reg['body'], reg['evidence_id']) == value['bound'], 'bind mismatch')
        elif kind == 'accept':
            row, ack, taken = value
            require(owner.accept(row, ack) == taken, 'changed acceptance')
        else:
            t = value['initial_tick_ns']
            require(dict(initial_tick_ns=t, **owner.inspect()) == value, 'different use-time decision')
            uses[t] = value, current
    return grid, observed, uses, refs, pending


def linkage(view, refs, i, op):
    """Count all foreign references separately from false support for the selected phase."""
    phase, = view['phases']
    any_foreign = required_foreign = False
    for ref in view['evidence_ids']:
        origin, body = refs[ref]
        queue = body['kind'] == run.QUEUE
        tokens = [x['operation_id'] for x in body['items']] if queue else [body.get('operation_id')]
        if origin != i or any(t is not None and t != op['operation_id'] for t in tokens):
            any_foreign = True
            required_foreign |= not queue or phase in ('q3', 'q5')
    return any_foreign, required_foreign


def outcome(point, truth):
    return 'unknown' if point is None else 'right' if point == truth else 'wrong'


def lane(record, audit, labels):
    grid, observed, uses, refs, pending = audit
    ledger = record['ledger']
    counts = {arm: Counter({k: 0 for k in FIELDS}) for arm in ARMS}
    delays, first = defaultdict(list), defaultdict(dict)
    paired, paired_use, statuses = Counter(), Counter(), Counter()
    for arm in ARMS:
        counts[arm].update(tasks=1, operations=len(ledger), ticks=run.TICKS, uses=refresh.SLOTS,
                           missing=run.TICKS-len(observed), use_missing=refresh.SLOTS-len(uses))
        counts[arm]['missing_final'] = labels.count(None)
    for t, (row, ack, _) in observed.items():
        arrival = ack['received_ns']
        delays['tick_to_receipt_ns'].append(arrival - t)
        statuses[row['operation_binding']['status']] += 1
        i = at(ledger, t)
        if i is None or labels[i] is None:
            for c in counts.values():
                c['outside' if i is None else 'unknown_destination'] += 1
            continue
        op, truth = ledger[i], labels[i]
        results = []
        for arm, view in (('unbound', row['unbound']), ('strict', row)):
            c = counts[arm]
            c['known'] += 1
            phases = view['phases']
            point = phases[0] if len(phases) == 1 else None
            answer = outcome(point, truth)
            c[answer] += 1
            c['excluded'] += truth not in phases
            c['ordinary_as_incident'] += answer == 'wrong' and truth == 'q0'
            c['incident_as_ordinary'] += answer == 'wrong' and point == 'q0'
            if point:
                foreign, false = linkage(view, refs, i, op)
                c['foreign_reference'] += foreign
                c['false_link'] += false
                if false:
                    first[arm, 'false'].setdefault(i, t)
                if answer == 'wrong':
                    first[arm, 'wrong'].setdefault(i, t)
                require(natural(view['valid_until_ns']), 'singleton missing deadline')
                if answer == 'right':
                    timely = arrival <= t + LIMIT and arrival < min(op['end_ns'], t+run.PERIOD, view['valid_until_ns'])
                    c['timely_right' if timely else 'late_right'] += 1
                    if timely:
                        first[arm, 'timely'].setdefault(i, arrival - op['start_ns'])
                        c['timely_right_linked'] += not false
                    answer = 'timely_right' if timely else 'late_right'
            results.append(answer)
        paired['->'.join(results)] += 1
    for t, (check, i) in uses.items():
        now = check['checked_ns']
        row = observed[check['latest_tick_ns']][0]
        delays['receipt_to_use_ns'].append(now - observed[t][1]['received_ns'])
        delays['latest_tick_to_use_ns'].append(now - row['tick_ns'])
        initial = at(ledger, t)
        results = []
        for arm, field in (('unbound', 'unbound_owner_phase'), ('strict', 'owner_phase')):
            point = check[field]
            c = counts[arm]
            if i is None:
                if check['order'] > ledger[-1]['end_order']:
                    c['use_ended'] += 1
                    c['after_end'] += point is not None
                else:
                    c['use_before_start'] += 1
                continue
            if labels[i] is None:
                c['use_unknown_destination'] += 1
                continue
            status = outcome(point, labels[i])
            results.append(status)
            c['use_active'] += 1
            c['use_' + status] += 1
            if point:
                view = row if arm == 'strict' else row['unbound']
                c['use_false_link'] += linkage(view, refs, i, ledger[i])[1]
            if initial is not None and labels[initial] and labels[initial] != labels[i]:
                c['use_changed'] += 1
                c['use_changed_' + status] += 1
        if results:
            paired_use['->'.join(results)] += 1
    per_operation = {}
    for arm, c in counts.items():
        for key in ('timely', 'wrong', 'false'):
            c['operations_' + ('false_link' if key == 'false' else key)] = len(first[arm, key])
        delays[arm + '_first_timely_ns'] = list(first[arm, 'timely'].values())
        per_operation[arm] = [first[arm, 'timely'].get(i) for i in range(len(ledger))]
        for key in ('wrong', 'false_link', 'excluded', 'use_wrong'):
            c['tasks_' + key] = int(c[key] > 0)
        require(c['known'] == c['right'] + c['wrong'] + c['unknown']
                and c['right'] == c['timely_right'] + c['late_right']
                and c['ticks'] == c['known'] + c['missing'] + c['outside'] + c['unknown_destination']
                and c['use_active'] == c['use_right'] + c['use_wrong'] + c['use_unknown']
                and c['uses'] == c['use_active'] + c['use_missing'] + c['use_ended']
                + c['use_before_start'] + c['use_unknown_destination'], 'denominator error')
    return counts, delays, paired, paired_use, statuses, per_operation, pending


def summarize(raw, freeze, logs):
    sealed = freeze['sealed_ns']
    require(set(freeze) == {'raw_sha256', 'sealed_ns'} and natural(sealed)
            and freeze['raw_sha256'] == run.digest(raw), 'unsealed decisions')
    records = [parse(line) for line in raw.splitlines()]
    schedule = list(assignment.schedule())
    require(len(records) == 2 * len(schedule) == 48, 'incomplete paired series')
    failures = [dict(index=i, error=r['failed']) for i, r in enumerate(records) if 'failed' in r]
    if failures:
        return dict(plan=assignment.PLAN, freeze=freeze, complete=False, failures=failures, planned_tasks=48)
    sessions, identities, domains = set(), set(), set()
    audits = []
    for pair, (condition, offset, assignments) in enumerate(schedule):
        lanes = records[2*pair:2*pair+2]
        for j, r in enumerate(lanes):
            require(r['plan'] == assignment.PLAN and natural(r['pair']) and r['pair'] == pair
                    and r['condition'] == condition and r['assignment'] == assignments[j]
                    and r['offset_ms'] == offset, 'changed design')
            audit = replay(r, lanes[1-j], sealed)
            grid = audit[0]
            key = binding(grid, task_bound=True)
            domains.add(key[4])
            if not j:
                previous = grid
                require(key[1] not in sessions, 'reused session')
                sessions.add(key[1])
            else:
                require(previous['binding'] == grid['binding'] and previous['origin_ns'] == grid['origin_ns'],
                        'unpaired tasks')
            for token in [key[-1], *(op['operation_id'] for op in r['ledger'])]:
                require(names([token]) and token not in identities, 'invalid or repeated identity')
                identities.add(token)
            audits.append(audit)
    require(len(domains) == 1, 'mixed clocks')
    index = destination_score.receipts(logs, sealed)
    counts = defaultdict(lambda: {arm: Counter() for arm in ARMS})
    paired, uses, statuses = (defaultdict(Counter) for _ in range(3))
    times = defaultdict(lambda: defaultdict(list))
    tasks = []
    complete = True
    for r, audit in zip(records, audits, strict=True):
        key = binding(audit[0], task_bound=True)
        labels = physical_labels(index, key, r['ledger'])
        local, delays, pairs, use_pairs, states, per_operation, pending = lane(r, audit, labels)
        condition, role = r['condition'], r['assignment']
        complete &= not (pending or None in labels or local['strict']['missing'] or local['strict']['use_missing'])
        tasks.append(dict(pair=r['pair'], assignment=role, condition=condition, offset_ms=r['offset_ms'],
                          labels=labels, pending_inputs=pending, counts=local, first_timely_ns=per_operation))
        for name in ('all', condition, condition + '_' + role, condition + '_' + str(r['offset_ms'])):
            for arm in ARMS:
                counts[name][arm].update(local[arm])
            paired[name].update(pairs)
            uses[name].update(use_pairs)
            statuses[name].update(states)
            for field, values in delays.items():
                times[name][field].extend(values)
    require(not index, 'unmatched receiver records')
    return dict(plan=assignment.PLAN, freeze=freeze, complete=complete, sessions=len(sessions),
                receipt_sha256={k: run.digest(v) for k, v in logs.items()}, deadline_ns=LIMIT,
                groups=counts, binding_status=statuses, paired=paired, paired_use=uses, tasks=tasks,
                times={g: {k: destination_score.times(v) for k, v in fields.items()} for g, fields in times.items()},
                scope='Physical destination of complete local results, repeated observations of the same operations. '
                      'Pairs are unbound to strict. No corporate incident, autonomy or intervention labels.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    root = args.folder
    raw = (root / 'raw.jsonl').read_bytes()
    freeze = parse((root / 'freeze.json').read_bytes())
    require(freeze['raw_sha256'] == run.digest(raw), 'changed sealed decisions')
    result = summarize(raw, freeze, {k: (root / (k + '.jsonl')).read_bytes() for k in destination.ROUTES})
    output = root / 'results.json'
    if args.verify:
        require(result == parse(output.read_bytes()), 'changed results')
    else:
        with output.open('xb') as f:
            f.write((json.dumps(result, sort_keys=True, indent=2, allow_nan=False) + chr(10)).encode())
    print('Complete', result['complete'])
    if 'groups' in result:
        for name in ('all', *assignment.CONDITIONS):
            for arm in ARMS:
                c = result['groups'][name][arm]
                print(name, arm, {k: c[k] for k in ('timely_right', 'wrong', 'unknown', 'false_link',
                                                    'use_right', 'use_wrong', 'use_unknown')})
