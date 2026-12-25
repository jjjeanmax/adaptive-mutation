"""Holder-side evaluation of sealed request masks. No estimator input or actuation.

The holder supplies an independent, complete request register, measured receipt
times and phase intervals on one clock. This join checks consistency, not their
provenance. All times are integer ns. Each timestamp has absolute error <= u,
so comparing two stamps requires a margin of 2u. The register is the denominator.
"""
from bisect import bisect_right
from collections import defaultdict


LIMIT = 250_000_000
SCOPE = {'session', 'task', 'version'}
COMMON = SCOPE | {'request', 'at'}


def _require(ok):
    if not ok:
        raise ValueError('invalid request, binding, clock or interval')


def _ns(value):
    return type(value) is int and value >= 0


def _scope(row, fields):
    _require(type(row) is dict and row.keys() == fields)
    _require(all(type(row[k]) is str and row[k].strip() for k in ('session', 'task')))
    _require(type(row['version']) is int and row['version'] > 0)
    return row['session'], row['task']


def _requests(rows, *, predictions):
    out = {}
    fields = COMMON | ({'mask', 'bound', 'arrival'} if predictions else {'finish'})
    for row in rows:
        _scope(row, fields)
        key, at = row['request'], row['at']
        _require(type(key) is str and key.strip() and key not in out and _ns(at))
        if predictions:
            mask, arrival = row['mask'], row['arrival']
            _require(type(row['bound']) is bool and type(mask) is int and 1 <= mask <= 63)
            _require(arrival is None or (_ns(arrival) and arrival >= at))
        else:
            finish = row['finish']
            _require(finish is None or (_ns(finish) and finish > at))
        out[key] = row
    return out


def _index(rows):
    """Only distinct tasks may overlap. Coalesce artificial same-phase cuts."""
    groups = defaultdict(list)
    for row in rows:
        pair = _scope(row, SCOPE | {'start', 'end', 'phase'})
        start, end, phase = row['start'], row['end'], row['phase']
        _require(_ns(start) and _ns(end) and start < end)
        _require(phase is None or (type(phase) is int and 0 <= phase <= 5))
        groups[pair].append((start, end, row['version'], phase))
    result = {}
    for pair, spans in groups.items():
        merged = []
        for start, end, version, phase in sorted(spans, key=lambda x: x[0]):
            if merged:
                first, last, prev_version, prev_phase = merged[-1]
                _require(last <= start)
                if last == start and version == prev_version and phase == prev_phase:
                    merged[-1] = (first, end, version, phase)
                    continue
            merged.append((start, end, version, phase))
        result[pair] = ([s[0] for s in merged], merged)
    return result


def _resolve(index, row, stamp, margin):
    starts, spans = index.get((row['session'], row['task']), ((), ()))
    i = bisect_right(starts, stamp) - 1
    if i < 0:
        return None
    start, end, version, phase = spans[i]
    if (version != row['version'] or phase is None or
            stamp - start <= margin or end - stamp <= margin):
        return None
    return phase, end


def score(predictions, registry, intervals, *, uncertainty_ns=0):
    """Return aggregate diagnostics only. A missing phase and a bad binding can overlap.

    n includes every registered request with a resolved label. right counts
    verified correct singletons, timely its subset with all three strict timing
    checks. excluded counts verified masks missing the label, even multi-bit
    masks. Missing/unverified predictions cannot pass a phase by omission.
    crossed counts receipts at or beyond the labelled interval's end. A later
    *different* verified phase of the same version is counted separately.
    """
    _require(_ns(uncertainty_ns) and all(type(x) is list for x in
                                         (predictions, registry, intervals)))
    margin = 2 * uncertainty_ns
    roster = _requests(registry, predictions=False)
    answers = _requests(predictions, predictions=True)
    _require(answers.keys() <= roster.keys())
    index = _index(intervals)
    phases = {f'q{q}': dict(n=0, right=0, timely=0, excluded=0, unverified=0,
                           crossed=0, boundary_uncertain=0, changed_phase=0)
              for q in range(6)}
    out = dict(total=len(roster), unverified=0, unknown=0, phases=phases,
               missing_prediction=0, binding_mismatch=0, unbound=0,
               missing_arrival=0, missing_finish=0)
    for key, row in roster.items():
        answer = answers.get(key)
        problem = None
        if answer is None:
            problem = 'missing_prediction'
        elif any(answer[k] != row[k] for k in COMMON):
            problem = 'binding_mismatch'
        elif not answer['bound']:
            problem = 'unbound'
        if problem:
            out[problem] += 1
            out['unverified'] += 1
        interval = _resolve(index, row, row['at'], margin)
        if interval is None:
            out['unknown'] += 1
            continue
        q, end = interval
        cell = phases[f'q{q}']
        cell['n'] += 1
        if problem:
            cell['unverified'] += 1
            continue
        right = answer['mask'] == 1 << q
        cell['right'] += int(right)
        cell['excluded'] += int(not answer['mask'] & (1 << q))
        arrival, finish = answer['arrival'], row['finish']
        out['missing_arrival'] += int(arrival is None)
        out['missing_finish'] += int(finish is None)
        if arrival is None:
            continue
        if arrival >= end + margin:
            cell['crossed'] += 1
            later = _resolve(index, row, arrival, margin)
            cell['changed_phase'] += int(later is not None and later[0] != q)
        elif arrival + margin >= end:
            cell['boundary_uncertain'] += 1
        if right and finish is not None and arrival + margin < min(row['at'] + LIMIT, finish, end):
            cell['timely'] += 1
    for field in ('crossed', 'boundary_uncertain', 'changed_phase'):
        out[field] = sum(cell[field] for cell in phases.values())
    for cell in phases.values():
        n = cell['n']
        cell['both'] = (n > 0 and not cell['unverified'] and
                        5 * cell['timely'] >= 4 * n and 20 * cell['excluded'] <= n)
    out['all_met'] = (not out['unknown'] and not out['unverified'] and
                      all(cell['both'] for cell in phases.values()))
    return out
