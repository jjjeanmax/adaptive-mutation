"""Verify a frozen run and print a deterministic per-request report, without collecting data."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median

CONDITIONS = ('ended_before_probe', 'ended_after_probe_before_use', 'active_at_use')
ARMS = ('baseline', 'probe', 'unavailable')
PHASES = ['q0', 'q1', 'q2', 'q3', 'q4', 'q5']
FRESH_NS = 2_000_000_000
CONTENTS = b'first\nsecond\nthird\n'


def check(ok, message):
    if not ok:
        raise ValueError(message)


def stamp(record, key):
    value = record[key]
    check(type(value) is int and value >= 0, 'invalid timestamp: ' + key)
    return value


def order_at(start, end, requested, observed, used):
    if used < start:
        return 'not_started_at_use'
    if end <= requested:
        return 'ended_before_probe'
    if end <= observed:
        return 'ended_during_probe_before_status'
    if end <= used:
        return 'ended_after_probe_before_use'
    return 'active_at_use'


def audit_pair(index, condition, clock, prediction, reference, pred_digest):
    p, r = prediction, reference
    check(p['index'] == r['index'] == index and p['condition'] == condition
          and r['prediction_sha256'] == pred_digest, 'prediction/reference pairing or digest')
    names = ('snapshot_ns', 'tick_ns', 'issued_ns', 'received_ns', 'request_sent_ns', 'used_ns')
    obs = [stamp(p, k) for k in names]
    check(obs == sorted(obs), 'receiver timeline out of order')
    snapshot, tick, _, _, requested, used = obs
    check(used <= stamp(r, 'prediction_fixed_ns') <= stamp(r, 'reference_opened_ns'),
          'use decision was not frozen before reference opening')
    task, nonce, binding = p['task_id'], p['request_id'], p['binding']
    check(isinstance(task, str) and task and isinstance(nonce, str) and nonce, 'missing identity')
    check(isinstance(binding, list) and len(binding) == 5 and binding[0] == 'local-service'
          and all(isinstance(s, str) and s for s in binding)
          and binding[3:] == ['booked/' + task, clock] and p['clock'] == clock
          and r['binding'] == binding and r['task_id'] == task, 'foreign reference, clock or task')
    begin, end = stamp(r, 'service_begin_ns'), stamp(r, 'service_end_ns')
    read_start, read_end = stamp(r, 'read_begin_ns'), stamp(r, 'read_end_ns')
    check(begin <= read_start <= read_end <= end and begin <= snapshot < end,
          'initial estimate or read outside service interval')
    check(r['bytes_read'] == r['service_bytes_read'] == len(CONTENTS)
          and r['content_sha256'] == r['service_content_sha256'] == sha256(CONTENTS).hexdigest(),
          'wrong completed read')
    finish = r['suppressed_finish']
    check(finish['kind'] == 'finish' and finish['seq'] == 3 and finish['task_id'] == task
          and finish['binding'] == binding and stamp(finish, 'source_ns') == end,
          'missing or mismatched terminal receipt withheld from the consumer')
    intervals = {'service': (begin, end)}
    if r.get('caller_begin_ns') is not None or r.get('caller_end_ns') is not None:
        lo, hi = stamp(r, 'caller_begin_ns'), stamp(r, 'caller_end_ns')
        check(lo <= begin < end <= hi <= r['reference_opened_ns'], 'inconsistent independent caller interval')
        intervals['caller'] = (lo, hi)

    check(set(p['decisions']) == set(p['reasons']) == set(ARMS), 'missing paired arm')
    active = {}
    for arm, values in p['decisions'].items():
        check(values in (['q5'], PHASES) and isinstance(p['reasons'][arm], str) and p['reasons'][arm],
              'invalid received decision: ' + arm)
        active[arm] = values == ['q5']
    reasons = p['reasons']
    check(p['initial_phases'] == ['q5'], 'required initial supported point unavailable')
    check(active['baseline'] == (reasons['baseline'] == 'supported_at_observed_cutoff'), 'baseline reason mismatch')
    if active['baseline']:
        check(p['initial_phases'] == ['q5'] and max(used - snapshot, used - tick) <= FRESH_NS
              and used < begin + 4_000_000_000, 'unsupported or stale original point')

    reply = p['probe_reply']
    source = None
    timing = {}
    if reply is not None:
        source, arrival = stamp(reply, 'source_ns'), stamp(reply, 'received_ns')
        check(reply['binding'] == binding and reply['task_id'] == task and reply['request_id'] == nonce,
              'reply binding or nonce mismatch')
        check(requested <= source <= arrival <= used, 'reply timeline inconsistent with use')
        check(type(reply['active']) is bool and reply['active'] == (begin <= source < end),
              'service status disagrees with event-time reference')
        timing = {'request_to_reply': arrival - requested, 'status_to_use': used - source}
    expected_reason = 'probe_unavailable'
    if reply is not None:
        if used - source > FRESH_NS:
            expected_reason = 'probe_time_invalid'
        else:
            expected_reason = 'probe_confirmed_active' if reply['active'] else 'probe_reports_inactive'
    if not active['baseline']:
        expected_reason = 'baseline_withheld'
    check(reasons['probe'] == expected_reason and active['probe'] == (expected_reason == 'probe_confirmed_active'),
          'probe decision inconsistent with available evidence')
    missing_reason = 'probe_unavailable' if active['baseline'] else 'baseline_withheld'
    check(not active['unavailable'] and reasons['unavailable'] == missing_reason,
          'missing-reply control retained a point or used the physical reply')
    orders, truth = {}, {}
    for name, (start, stop) in intervals.items():
        truth[name] = start <= used < stop
        orders[name] = order_at(start, stop, requested, source, used) if source is not None else 'source_unavailable'
    return dict(index=index, assigned=condition, observed_order=orders, active_at_use=truth,
                retained=active, reasons=reasons, timings_ns=timing)


def load_lines(path, errors):
    records = {}
    try:
        lines = path.read_bytes().splitlines()
    except OSError as exc:
        errors.append(f'{path.name}: {exc.strerror}')
        return records
    for line_no, raw in enumerate(lines, 1):
        try:
            row = json.loads(raw)
            index = row['index']
            check(type(index) is int and 0 <= index < 24, 'unexpected index')
            if index in records:
                records[index] = None
                raise ValueError(f'duplicate index {index}')
            records[index] = (row, sha256(raw).hexdigest())
        except (ValueError, KeyError, TypeError) as exc:
            errors.append(f'{path.name}, line {line_no}: {exc}')
    return records


def summarize(sessions):
    totals = defaultdict(Counter)
    orders = Counter()
    times = defaultdict(list)
    for row in sessions:
        assigned = row['assigned']
        for label in ('service', 'caller'):
            actual = row.get('observed_order', {}).get(label, 'unresolved')
            orders[label + '/' + assigned + '/' + actual] += 1
            active = row.get('active_at_use', {}).get(label)
            strata = ['all', 'assigned/' + assigned, 'observed/' + actual]
            for arm in ARMS:
                for stratum in strata:
                    c = totals['/'.join((label, stratum, arm))]
                    if active is None:
                        c['unresolved'] += 1
                        continue
                    retained = row['retained'][arm]
                    state = 'active' if active else 'ended'
                    c[state] += 1
                    c[state + ('_retained' if retained else '_withheld')] += 1
                    if row['reasons'][arm] == 'probe_unavailable':
                        c['reply_unavailable'] += 1
        for name, ns in row.get('timings_ns', {}).items():
            times[name].append(ns)
    return dict(endpoints=dict(totals), assigned_and_observed=dict(orders),
                actual_reply_timing_ns={k: dict(n=len(v), minimum=min(v), median=median(v), maximum=max(v))
                                        for k, v in times.items()})


def score(root):
    root = Path(root)
    plan = list(CONDITIONS) * 8
    Random(131226).shuffle(plan)
    errors = []
    predictions = load_lines(root / 'predictions.jsonl', errors)
    references = load_lines(root / 'references.jsonl', errors)
    try:
        sched = json.loads((root / 'schedule.json').read_bytes())
        check(sched['conditions'] == plan and (sched['seed'], sched['repeats']) == (131226, 8),
              'schedule differs from registration')
        check(sched['study_sha256'] == sha256(Path(__file__).with_name('study.py').read_bytes()).hexdigest(),
              'collector digest differs from run')
        clock = sched['clock']
        check(isinstance(clock, str) and clock, 'missing schedule clock')
    except (OSError, ValueError, TypeError, KeyError) as exc:
        errors.append(str(exc))
        clock = None
    ids = {key: Counter(str(entry[0].get(key)) for entry in predictions.values() if entry)
           for key in ('request_id', 'task_id')}
    sessions = []
    for index, condition in enumerate(plan):
        try:
            check(clock is not None and predictions.get(index) and references.get(index), 'incomplete registered pair')
            p, digest = predictions[index]
            check(all(counts[str(p[key])] == 1 for key, counts in ids.items()), 'reused task or nonce')
            row = audit_pair(index, condition, clock, p, references[index][0], digest)
            if p['probe_reply'] is None:
                errors.append(f'index {index}: missing physical status reply; actual order unresolved')
            if 'caller' not in row['active_at_use']:
                errors.append(f'index {index}: caller sensitivity endpoint unresolved')
        except (ValueError, TypeError, KeyError) as exc:
            errors.append(f'index {index}: {exc}')
            row = dict(index=index, assigned=condition, unresolved=str(exc))
        sessions.append(row)
    return dict(planned=len(plan), valid=sum('unresolved' not in row for row in sessions),
                integrity_errors=errors, sessions=sessions, **summarize(sessions))


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('run_directory', type=Path)
    result = score(parser.parse_args().run_directory)
    print(json.dumps(result, indent=2, sort_keys=True))
    raise SystemExit(1 if result['integrity_errors'] else 0)
