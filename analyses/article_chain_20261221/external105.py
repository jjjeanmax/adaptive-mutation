"""Holder-side diagnostics for the 50 ms monitor, separate from blind-windows/1.

No imports from predictors, archives or reference datasets. Inputs are sealed
independently. A matching digest does not establish provenance or causality.
"""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter
import hashlib
import json
from pathlib import Path
import re


MODES = ('agree', 'sustained', 'access')
CONTRACTS = {'external105/1': MODES,
             'external107/1': ('agree', 'repeated', 'confirm')}
FIRST, LAST = 4, 40_000_000
STEP, LIMIT = 50_000_000, 250_000_000
UNKNOWN = 6


def require(ok, message='invalid diagnostic record'):
    if not ok:
        raise ValueError(message)


def _unique(items):
    result = dict(items)
    require(len(result) == len(items), 'duplicate JSON key')
    return result


def _invalid(_):
    raise ValueError('only integers are supported')


def parse(raw):
    require(type(raw) is bytes, 'expected bytes')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=_unique,
                      parse_float=_invalid, parse_constant=_invalid)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pack(row):
    return json.dumps(row, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def reply_digest(row, response):
    """Bind the entire observed packet and the request inside that packet."""
    require(response in row['responses'], 'response not in packet')
    return digest(pack(dict(packet=row, request=response[0])))


def _sealed(raw, pin):
    require(type(raw) is bytes and digest(raw) == pin, 'digest mismatch')
    return parse(raw)


def _fields(row, keys):
    require(type(row) is dict and set(row) == set(keys.split()), 'unexpected fields')


def _hash(value):
    require(type(value) is str and re.fullmatch('[a-f0-9]{64}', value), 'invalid SHA-256')


def _key(row):
    scope = row['session'], row['task']
    require(all(type(s) is str and re.fullmatch('[a-z0-9]{12,64}', s) for s in scope),
            'invalid pseudonym')
    return scope


def _uint(v):
    require(type(v) is int and v >= 0, 'expected nonnegative integer')
    return v


def artifact_version(plan, kind):
    """All four artifacts and the report must share the sealed plan's version."""
    return kind + plan['version'].removeprefix('external')


def decode_plan(plan_bytes, pin):
    plan = _sealed(plan_bytes, pin)
    _fields(plan, 'version models observation_sha256 tasks')
    require(type(plan['version']) is str and plan['version'] in CONTRACTS, 'plan version')
    _fields(plan['models'], ' '.join(CONTRACTS[plan['version']]))
    for value in plan['models'].values():
        _hash(value)
    _hash(plan['observation_sha256'])
    require(type(plan['tasks']) is list and plan['tasks'], 'empty plan')
    counts = {}
    for item in plan['tasks']:
        _fields(item, 'session task last_tick')
        ids = _key(item)
        stop = _uint(item['last_tick'])
        require(ids not in counts and FIRST <= stop <= LAST, 'duplicate task or invalid horizon')
        counts[ids] = stop
    return plan, counts


def _reason(q, why, mode, status, tick, request, final):
    require(_uint(q) <= UNKNOWN, 'phase code')
    if status == 'missing_source':
        require(q == UNKNOWN and why == 'missing_source', 'missing telemetry')
    elif q == UNKNOWN:
        require((why == 'uncertain' and request < tick)
                or (why == 'no_followup' and final)
                or (why == 'competing' and status == 'observed' and mode != 'agree'),
                'unknown reason')
    else:
        require(status == why == 'observed', 'invalid singleton')


def _predictions(plan, counts, pin, raw, sealed):
    modes = CONTRACTS[plan['version']]
    data = _sealed(raw, sealed)
    _fields(data, 'version plan_sha256 observation_sha256 models rows')
    require(data['version'] == artifact_version(plan, 'predictions') and data['plan_sha256'] == pin
            and data['models'] == plan['models']
            and data['observation_sha256'] == plan['observation_sha256'], 'prediction bindings')
    n = sum(last - FIRST + 1 for last in counts.values()) * len(modes)
    require(type(data['rows']) is list and len(data['rows']) == n, 'incomplete stream')
    last_tick, states, calls = {}, {}, {}
    for row in data['rows']:
        _fields(row, 'session task mode tick final source responses')
        ids, mode, tick = _key(row), row['mode'], _uint(row['tick'])
        status, final = row['source'], row['final']
        require(ids in counts and mode in modes, 'unknown task or mode')
        stream = (ids, mode)
        require(tick == last_tick.get(stream, FIRST - 1) + 1 and tick <= counts[ids]
                and final is (tick == counts[ids]), 'missing, repeated or out-of-order tick')
        last_tick[stream] = tick
        require(status in ('observed', 'empty_window', 'recovering', 'missing_source')
                and states.setdefault((ids, tick), status) == status, 'source disagreement')
        require(type(row['responses']) is list and len(row['responses']) <= 3, 'packet size')
        for answer in row['responses']:
            require(type(answer) is list and len(answer) == 3, 'invalid response')
            request, q, why = answer
            require(FIRST <= _uint(request) <= tick <= request + 2, 'invalid response tick')
            ref = ids, mode, request
            require(ref not in calls, 'duplicate response')
            _reason(q, why, mode, status, tick, request, final)
            calls[ref] = row, answer
        if status == 'missing_source' or final:
            require(all((ids, mode, j) in calls for j in range(max(FIRST, tick-2), tick+1)),
                    'pending requests at close or source loss')
    require(len(calls) == n, 'missing responses')
    return data, calls


def validate_answers(plan_bytes, pin, answers_bytes, sealed):
    """Validate blind outputs without opening the reference or receipt files."""
    plan, counts = decode_plan(plan_bytes, pin)
    return _predictions(plan, counts, pin, answers_bytes, sealed)[0]


class Reference:
    """Interval support for a task. Cuts use their left limit, receipts do not."""
    def __init__(self, rows, end, routine):
        require(type(rows) is list, 'reference intervals')
        self.rows, self.ends, self.end = rows, [], end
        prev, err, last = 0, 0, -1
        for row in rows:
            _fields(row, 'start_ns stop_ns start_error_ns stop_error_ns phase')
            start, stop, left, right = (_uint(row[k]) for k in
                ('start_ns', 'stop_ns', 'start_error_ns', 'stop_error_ns'))
            q = row['phase']
            require(q is None or (_uint(q) < UNKNOWN and (not routine or q == 0)),
                    'phase or routine mismatch')
            require(start == prev and left == err and start + left < stop - right,
                    'gap, overlap or inconsistent interval bounds')
            require(q != last, 'merge adjacent identical labels first')
            self.ends.append(stop)
            prev, err, last = stop, right, q
        require(not rows or prev >= end, 'short reference: use null for uncovered time')

    def at_cut(self, cut):
        if not self.rows:
            return 'absent', None, None
        row = self.rows[bisect_left(self.ends, cut)]
        lower = row['stop_ns'] - row['stop_error_ns']
        if cut <= row['start_ns'] + row['start_error_ns'] or cut > lower:
            return 'boundary', None, None
        if row['phase'] is None:
            return 'absent', None, None
        return row['phase'], min(lower, self.end), min(row['stop_ns'] + row['stop_error_ns'], self.end)

    def at_receipt(self, lo, hi):
        if lo >= self.end:
            return 'beyond'
        if hi >= self.end:
            return 'boundary'
        if not self.rows:
            return 'absent'
        row = self.rows[bisect_right(self.ends, lo)]
        if lo < row['start_ns'] + row['start_error_ns'] or hi >= row['stop_ns'] - row['stop_error_ns']:
            return 'boundary'
        return 'absent' if row['phase'] is None else row['phase']


def _labels(plan, raw, reference_pin, pin, counts):
    data = _sealed(raw, reference_pin)
    _fields(data, 'version plan_sha256 origin tasks')
    require(data['version'] == artifact_version(plan, 'labels') and data['plan_sha256'] == pin
            and data['origin'] in ('exercise', 'external', 'unknown')
            and type(data['tasks']) is list, 'reference header')
    tasks = {}
    for item in data['tasks']:
        _fields(item, 'session task review activity autonomy binding independent evidence_sha256 intervals')
        ids = _key(item)
        require(ids in counts and ids not in tasks, 'unknown or duplicate reference task')
        require(item['review'] in ('confirmed', 'unconfirmed', 'disputed')
                and item['activity'] in ('routine', 'incident', 'unknown')
                and item['autonomy'] in ('autonomous', 'human', 'unknown')
                and item['binding'] in ('predecision', 'posthoc', 'unknown')
                and type(item['independent']) is bool, 'invalid provenance')
        if item['evidence_sha256'] is not None:
            _hash(item['evidence_sha256'])
        spans = Reference(item['intervals'], counts[ids]*STEP, item['activity'] == 'routine')
        tasks[ids] = item, spans
    require(tasks.keys() == counts.keys(), 'include unlabelled tasks explicitly')
    return data['origin'], tasks


def _delivery(plan, raw, receipt_pin, pin, sealed, calls):
    data = _sealed(raw, receipt_pin)
    require(type(data) is dict)
    data.setdefault('clock', 'unverified')
    _fields(data, 'version plan_sha256 answers_sha256 clock observer_sha256 rows')
    require(data['version'] == artifact_version(plan, 'receipts') and data['plan_sha256'] == pin
            and data['answers_sha256'] == sealed and type(data['rows']) is list
            and data['clock'] in ('receiver', 'replay', 'unverified'), 'receipt header')
    if data['observer_sha256'] is not None:
        _hash(data['observer_sha256'])
    times, packets = {}, {}
    for item in data['rows']:
        _fields(item, 'session task mode request tick received_ns error_ns reply_sha256')
        ids, mode = _key(item), item['mode']
        require(mode in CONTRACTS[plan['version']], 'receipt mode')
        ref = ids, mode, _uint(item['request'])
        require(ref in calls and ref not in times, 'unknown or duplicate receipt')
        row, answer = calls[ref]
        tick = _uint(item['tick'])
        require(tick == row['tick'] and item['reply_sha256'] == reply_digest(row, answer),
                'receipt does not bind this response')
        at, err = _uint(item['received_ns']), _uint(item['error_ns'])
        require(at + err >= tick*STEP, 'receipt earlier than final input')
        stamp = at, err, len(row['responses'])
        require(packets.setdefault((ids, mode, tick), stamp) == stamp,
                'inconsistent receipt time in one packet')
        times[ref] = max(tick*STEP, at - err), at + err
    # Each receipt binds one distinct answer and its entire packet. A lost
    # packet is possible, selective omission of answers in a received one isn't.
    require(sum(size for _, _, size in packets.values()) == len(times),
            'incomplete packet receipts')
    return data['clock'], data['observer_sha256'], times


def _candidate(meta, origin, clock, observer):
    """Filter on holder-supplied fields, never an assertion of independence."""
    if (origin != 'external' or clock != 'receiver' or observer is None
            or not meta['independent'] or meta['review'] != 'confirmed'
            or meta['binding'] != 'predecision' or meta['evidence_sha256'] is None):
        return None
    if meta['activity'] == 'routine':
        return 'routine'
    if meta['activity'] == 'incident' and meta['autonomy'] == 'autonomous':
        return 'autonomous_incident'
    return None


def _counts(keys):
    return dict.fromkeys(keys.split(), 0)


def _metrics():
    return dict(
        tasks=0, requests=0, missing_receipts=0, emitted_unknown=0,
        tasks_with_known_cut=0, tasks_with_all_cuts_known=0, tasks_with_all_receipts=0,
        tasks_with_wrong_cut=0, tasks_with_wrong_receipt=0, tasks_with_any_timely_hit=0,
        cut_unlabelled=_counts('absent boundary'), receipt_unlabelled=_counts('absent boundary beyond'),
        cut=[_counts('n correct wrong uncertain missing_receipt timely_lower timely_upper') for _ in range(6)],
        receipt=[_counts('n correct wrong uncertain timely_lower timely_upper') for _ in range(6)],
        cut_matrix=[[0]*7 for _ in range(6)], receipt_matrix=[[0]*7 for _ in range(6)],
        latency_ns=dict(n=0, max_upper=None, sum_lower=0, sum_upper=0))


def _add(m, cut, answer, label, delivery, received):
    m['requests'] += 1
    m['emitted_unknown'] += int(answer == UNKNOWN)
    deadline = cut + LIMIT
    if delivery is None:
        m['missing_receipts'] += 1
    else:
        lo, hi = delivery
        lat = m['latency_ns']
        lat['n'] += 1
        lat['max_upper'] = max(lat['max_upper'] or 0, hi - cut)
        lat['sum_lower'] += lo - cut
        lat['sum_upper'] += hi - cut
        if type(received) is str:
            m['receipt_unlabelled'][received] += 1
        else:
            c = m['receipt'][received]
            m['receipt_matrix'][received][answer] += 1
            _compare(c, answer, received)
            if answer == received:
                c['timely_lower'] += int(hi <= deadline)
                c['timely_upper'] += int(lo <= deadline)
    q, earliest_end, latest_end = label
    if type(q) is str:
        m['cut_unlabelled'][q] += 1
        return
    c = m['cut'][q]
    m['cut_matrix'][q][answer] += 1
    _compare(c, answer, q)
    if delivery is None:
        c['missing_receipt'] += 1
    elif answer == q:
        c['timely_lower'] += int(hi <= deadline and hi < earliest_end)
        c['timely_upper'] += int(lo <= deadline and lo < latest_end)


def _compare(c, answer, target):
    c['n'] += 1
    c['uncertain' if answer == UNKNOWN else 'correct' if answer == target else 'wrong'] += 1


def _summary(tasks, counts, origin, clock, observer):
    keys = ('review', 'activity', 'autonomy', 'binding')
    values = {k:Counter() for k in keys}
    missing_evidence = dependent = 0
    selections = {}
    counts_by_group = {}
    for ids, (meta, spans) in tasks.items():
        for k in keys:
            values[k][meta[k]] += 1
        missing_evidence += int(meta['evidence_sha256'] is None)
        dependent += int(not meta['independent'])
        label = _candidate(meta, origin, clock, observer)
        groups = ['all']
        if label:
            groups.append(label)
        selections[ids] = groups
        entry = counts_by_group.setdefault(meta['activity'], _counts(
            'tasks planned_requests tasks_with_known_cut tasks_with_all_cuts_known '
            'known_cuts boundary_cuts absent_cuts'))
        entry['tasks'] += 1
        entry['planned_requests'] += counts[ids] - FIRST + 1
        known = 0
        for request in range(FIRST, counts[ids]+1):
            q = spans.at_cut(request*STEP)[0]
            if type(q) is int:
                known += 1
            else:
                entry[q+'_cuts'] += 1
        entry['known_cuts'] += known
        entry['tasks_with_known_cut'] += int(known > 0)
        entry['tasks_with_all_cuts_known'] += int(known == counts[ids] - FIRST + 1)
    return dict(by_attribute=values, by_activity=counts_by_group, without_evidence=missing_evidence,
                without_independence=dependent), selections


def score(plan_bytes, pin, answers_bytes, sealed, labels_bytes, labels_pin,
          receipts_bytes, receipts_pin):
    """Only the holder opens all four artifacts. No prediction is recomputed."""
    plan, counts = decode_plan(plan_bytes, pin)
    modes = CONTRACTS[plan['version']]
    _, calls = _predictions(plan, counts, pin, answers_bytes, sealed)
    clock, observer, times = _delivery(plan, receipts_bytes, receipts_pin, pin, sealed, calls)
    origin, tasks = _labels(plan, labels_bytes, labels_pin, pin, counts)
    summary, selections = _summary(tasks, counts, origin, clock, observer)
    groups = {name:{mode:_metrics() for mode in modes}
              for name in ('all', 'routine', 'autonomous_incident')}
    for ids, last in counts.items():
        spans = tasks[ids][1]
        selected = [groups[name] for name in selections[ids]]
        by_mode = {mode: Counter() for mode in modes}
        known = 0
        for request in range(FIRST, last+1):
            cut = request * STEP
            label = spans.at_cut(cut)
            known += int(type(label[0]) is int)
            for mode in modes:
                ref = ids, mode, request
                arrival = times.get(ref)
                answer = calls[ref][1][1]
                received = spans.at_receipt(*arrival) if arrival else None
                flags = by_mode[mode]
                flags['missing'] += int(arrival is None)
                flags['wrong_cut'] += int(type(label[0]) is int and answer not in (label[0], UNKNOWN))
                flags['wrong_receipt'] += int(type(received) is int and answer not in (received, UNKNOWN))
                if arrival and answer == label[0] and arrival[1] <= cut+LIMIT and arrival[1] < label[1]:
                    flags['hit'] += 1
                for g in selected:
                    _add(g[mode], cut, answer, label, arrival, received)
        for mode, flags in by_mode.items():
            for g in selected:
                counters = g[mode]
                counters['tasks'] += 1
                counters['tasks_with_known_cut'] += int(known > 0)
                counters['tasks_with_all_cuts_known'] += int(known == last-FIRST+1)
                counters['tasks_with_all_receipts'] += int(flags['missing'] == 0)
                counters['tasks_with_wrong_cut'] += int(flags['wrong_cut'] > 0)
                counters['tasks_with_wrong_receipt'] += int(flags['wrong_receipt'] > 0)
                counters['tasks_with_any_timely_hit'] += int(flags['hit'] > 0)
    return dict(version=artifact_version(plan, 'diagnostic'), status='descriptive_only',
                origin=origin, clock=clock, observer_record_supplied=observer is not None,
                plan_sha256=pin, answers_sha256=sealed, labels_sha256=labels_pin,
                receipts_sha256=receipts_pin, models=plan['models'], task_count=len(counts),
                requests_per_mode=len(calls)//len(modes), coverage=summary,
                all=groups.pop('all'), external_candidates=groups)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ('plan', 'answers', 'labels', 'receipts'):
        cli.add_argument(name, type=Path)
        cli.add_argument(name+'_sha256')
    args = cli.parse_args()
    values = []
    for name in ('plan', 'answers', 'labels', 'receipts'):
        values.extend((getattr(args, name).read_bytes(), getattr(args, name+'_sha256')))
    print(json.dumps(score(*values), sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
