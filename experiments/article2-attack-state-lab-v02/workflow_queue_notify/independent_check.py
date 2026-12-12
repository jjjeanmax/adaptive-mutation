"""Reconcile the paired trial from physical receipts, client intervals and frozen weights."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
import math
from pathlib import Path


HERE = Path(__file__).resolve().parent
PERIOD = 15_000_000
MAX_AGE = 18_000_000
CODES = ('A', 'B')
MODES = ('poll', 'notify')


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def truth(calls, tick):
    if any(entry <= tick < returning for _, entry, returning, _ in calls):
        return 1
    if any(before <= tick < after for before, _, _, after in calls):
        return None
    return 0


def probabilities(vector, model):
    expanded = [v for count in vector for v in (count, 1)]
    scaled = [(v - m) / s for v, m, s in zip(expanded, model['mean'], model['scale'], strict=True)]
    result = []
    for code in CODES:
        head = model['heads'][code]
        logit = (sum(x * w for x, w in zip(scaled,head['coefficients'],strict=True))
                 + head['intercept']) / head['temperature']
        result.append(1 / (1 + math.exp(-logit)))
    return result


def forecasts(records, mode, model, policy):
    """Consume only measurements already received on this session's time line."""
    cursor = 0
    previous_poll = None
    source_stamp = None
    value = None
    peaks = [0, 0]
    reference = [model['train_prevalence'][c] for c in CODES]
    for tick in range(PERIOD, 131 * PERIOD, PERIOD):
        while cursor < len(records) and records[cursor][4] < tick:
            kind, _, serial, stamp, arrival, *features = records[cursor]
            cursor += 1
            if mode == 'poll' and kind != 'poll':
                continue
            gap = kind == 'poll' and previous_poll is not None and serial != previous_poll + 1
            if kind == 'poll':
                previous_poll = serial
            require(source_stamp is None or stamp > source_stamp, 'nonmonotonic sensor readings')
            if gap or source_stamp is None or stamp - source_stamp > MAX_AGE:
                peaks = [0, 0]
            source_stamp = stamp
            value = None if arrival - stamp > MAX_AGE else features
            if value is None:
                peaks = [0, 0]
            else:
                for i in range(2):
                    peaks[i] = max(peaks[i], value[i + 2]) if value[i] > 0 else 0
        fresh = value is not None and tick - source_stamp <= MAX_AGE
        if not fresh:
            peaks = [0, 0]
        p = probabilities([*value, *peaks], model) if fresh else reference
        yield tick, [int(n >= policy['thresholds'][c]) for n, c in zip(p, CODES)], p if fresh else None


def check(raw_dir):
    artifacts = HERE.parent / 'workflow_queue_v2/measured'
    model = json.loads((artifacts / 'wq2-model.json').read_bytes())
    policy = json.loads((artifacts / 'wq2-policy.json').read_bytes())
    reg_sha = hashlib.sha256((HERE/'registration.json').read_bytes()).hexdigest()
    files = sorted(raw_dir.glob('g[0-9][0-9].json.gz'))
    require(len(files) == 12, 'expected twelve original captured groups')
    counts = {mode: {c: Counter() for c in CODES} for mode in MODES}
    boundaries = {mode: {c: Counter() for c in CODES} for mode in MODES}
    delivery = {mode: [] for mode in MODES}
    total_points = 0
    verified_forecasts = 0
    foreign = 0
    emitted = 0
    sids = set()
    for group, file in enumerate(files):
        with gzip.open(file, 'rb') as raw:
            batch = json.load(raw)
        require(batch['group'] == group and batch['registration_sha256'] == reg_sha, 'unbound group')
        sids.update(batch['sid'])
        foreign += sum(batch['foreign_rejected'])
        emitted += sum(batch['emitted'])
        events = {}
        for receive, actor, mode, tick, issue, a, b, reason, pa, pb in batch['events']:
            key = (actor, mode, tick)
            require(key not in events and tick <= issue <= receive, 'invalid timing or duplicate')
            events[key] = (a, b, reason, pa, pb)
            delivery[mode].append(receive - tick)
        require(len(events) == 2 * len(MODES) * 130, 'incomplete decision schedule')
        for actor in range(2):
            source = [r for r in batch['reads'] if r[1] == actor]
            require(all(r[3] <= r[4] for r in source) and
                    all(a[4] <= b[4] for a, b in zip(source,source[1:])), 'invalid ingress order')
            calls = {c: [v[4:] for v in batch['calls'] if v[0] == actor and v[1] == c and v[2] == 3] for c in CODES}
            for mode in MODES:
                for tick, estimate, prob in forecasts(source,mode,model,policy):
                    a, b, reason, pa, pb = events[(actor,mode,tick)]
                    require(estimate == [a,b] and (reason is None) == (prob is not None), 'decision mismatch')
                    if prob is not None:
                        require(all(abs(saved - calc) <= 1e-12 for saved,calc in zip((pa,pb),prob)), 'probability mismatch')
                    else:
                        require(pa is None and pb is None, 'fallback with measured probability')
                    verified_forecasts += 1
                    for c, point in zip(CODES,estimate):
                        y = truth(calls[c],tick)
                        outcome = 'unknown' if y is None else (('TN','FP'),('FN','TP'))[y][point]
                        counts[mode][c][outcome] += 1
                        total_points += 1
                for code_index, code in enumerate(CODES):
                    intervals = sorted(calls[code])
                    for i, (_, entry, returning, returned) in enumerate(intervals):
                        following = intervals[i + 1][0] if i + 1 < len(intervals) else 130 * PERIOD + 1
                        for label, start, end, expected in (
                                ('entry', entry, returning, 1), ('exit', returned, following, 0)):
                            if 1_440_000_000 < start <= 1_620_000_000:
                                continue
                            tick = ((start + PERIOD - 1) // PERIOD) * PERIOD
                            while tick < end and truth(intervals, tick) != expected:
                                tick += PERIOD
                            if tick < end and tick <= 130 * PERIOD:
                                cell = boundaries[mode][code]
                                cell[label + '_opportunities'] += 1
                                cell[label + '_first_errors'] += int(events[actor,mode,tick][code_index] != expected)
    require(len(sids) == 24, 'reused session')
    return {'registration_sha256':reg_sha, 'sessions':len(sids),'verified_timed_records':verified_forecasts,
            'verified_binary_answers':total_points,'confusion_all_phases':counts,
            'first_ticks_available_periods':boundaries,
            'source_notifications_emitted':emitted,'wrong_session_notifications_rejected':foreign,
            'delivery':{m:{'records':len(v),'missed_15ms_deadline':sum(n > PERIOD for n in v),'max_ns':max(v)}
                        for m,v in delivery.items()}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', type=Path, default=HERE/'measured')
    args = parser.parse_args()
    result = check(args.capture)
    registered = json.loads((args.capture/'result.json').read_bytes())
    for mode in MODES:
        for code in CODES:
            cell = registered['confusion'][f'{mode}/{code}/all']
            for key in ('TP', 'FP', 'FN', 'TN', 'unknown'):
                require(result['confusion_all_phases'][mode][code][key] == cell.get(key, 0),
                        f'{mode} {code} {key} confusion counts differ')
            cell = registered['boundaries_and_sessions'][f'{mode}/{code}/available_periods']
            for key, n in result['first_ticks_available_periods'][mode][code].items():
                require(n == cell.get(key, 0), f'{mode} {code} {key} boundary counts differ')
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
