"""Supplementary offline time coverage for 298. No new replies or labels."""
from collections import Counter
import contextlib
from hashlib import sha256
import io
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
MS = 1_000_000
REQUEST = 200 * MS
TTL = 250 * MS
EXPIRE = REQUEST + TTL
PINS = {
    'records298.json': 'efc024253277a972011ae18cc663007d883ed6ca05d6259ed298f09dc51af728',
    'score298.json': '2205234695e91380f59a88df83afb922cc9a5f41aa7f810ffaa6f3ae7a949236',
    'verify298.py': '9e06fe81870dd209d186f5e0a5486741cccfe7eac464100e186e56b5f007b7dc',
}


def require(ok, where):
    if not ok:
        raise ValueError(where)


def load():
    for name, pin in PINS.items():
        raw = (HERE / name).read_bytes().replace(b'\r\n', b'\n')
        require(sha256(raw).hexdigest() == pin, name)
    import verify298 as prior
    data = prior.read(HERE / 'records298.json')
    with contextlib.redirect_stdout(io.StringIO()):
        prior.verify(data, prior.read(HERE / 'score298.json'))
    return data['rows']


def overlap(a, b, start, end):
    return max(0, min(b, end) - max(a, start))


def duration(seen, end, begin, compute, done):
    require(seen < end <= EXPIRE and begin <= compute < done, 'interval')
    counts = dict(n=1, active_begin=int(seen <= begin < end),
                  active_compute=int(seen <= compute < end),
                  entire_compute=int(seen <= compute and done <= end),
                  active_done=int(seen <= done < end))
    split = 0
    for name, a, b in [('before', seen, begin), ('wait', begin, compute),
                       ('math', compute, done), ('after', done, done + TTL),
                       ('work', begin, done)]:
        held = overlap(a, b, seen, end)
        counts[name + '_ns'] = b - a
        counts[name + '_covered_ns'] = held
        counts[name + '_uncovered_ns'] = b - a - held
        if name != 'work':
            split += held
    require(split == end - seen, 'interval partition')
    # The denominator here is the part of the original lease after done.
    tail = max(0, EXPIRE - done)
    require(counts['after_covered_ns'] <= tail, 'post-expiry')
    counts['tail_ns'] = tail
    return counts


def row_values(record, side):
    # verify298 already checked all source pins, arithmetic results, event
    # order, exact plan, every census observation and every received notice.
    w = record['workers'][side]
    mask, label, seen = record['base'][side]
    begin, compute, done = (w[k] for k in ('begin', 'compute', 'done'))
    require(mask == 1 and label == 'quiet' and REQUEST < TTL <= record['release']
            <= seen < begin < compute < done <= w['join'] and begin < EXPIRE, 'base clock')
    require(done != EXPIRE and compute != EXPIRE, 'expiry tie')
    ends = {'expiry_only': EXPIRE}
    for owner, method, source, issue, at, checked, applied, status in record['rx']:
        if owner != side:
            continue
        require(method not in ends and method in ('group', 'root') and status == 'retired'
                and record['release'] <= source <= issue <= at < checked <= applied
                and seen < at and applied != EXPIRE, 'notification clock')
        if method == 'group':
            require(done <= w['empty'] <= source and w['join'] < applied, 'group order')
        end = min(applied, EXPIRE)
        require(not any(at <= t <= applied for t in (begin, compute, done)), 'cut straddled')
        ends[method] = end
    require(len(ends) == 3, 'comparison missing')
    return seen, begin, compute, done, ends


def stats(times):
    ordered = sorted(times)
    n = len(times)
    return dict(n=n, min=ordered[0], max=ordered[-1],
                median=(ordered[(n-1)//2] + ordered[n//2])/2)


def grid(compute, done):
    # Hypothetical start times only. Nothing here is an observed decision.
    require(0 < compute < done < 800*MS, 'range')
    return {start: compute - start for start in range(REQUEST, compute, REQUEST)
            if done < start + TTL}


def summarize(rows, pause=None):
    counts = {m: Counter() for m in ('expiry_only', 'root', 'group')}
    attempts, works, ages, lead, between = [], [], [], [], []
    missing, slack, ideal = [], [], Counter()
    bracket = {m: Counter() for m in ('root', 'group')}
    for record in rows:
        for i, (_, lag, _) in enumerate(record['plan']):
            if pause is not None and pause != lag:
                continue
            seen, begin, compute, done, ends = row_values(record, i)
            attempts.append(seen - TTL)
            ages.append(seen - REQUEST)
            lead.append(begin - seen)
            between.append(compute - seen)
            works.append(done - compute)
            missing.append(max(0, done - EXPIRE))
            for method, end in ends.items():
                counts[method].update(duration(seen, end, begin, compute, done))
                if method != 'expiry_only':
                    notice, = [r for r in record['rx'] if r[:2] == [i, method]]
                    bracket[method].update(duration(seen, min(EXPIRE, notice[4]),
                                                    begin, compute, done))
            budget = grid(compute, done)
            require(budget, 'no schedule')
            slack.append(max(budget.values()))
            available = [str(t // MS) for t, d in budget.items() if d > 50*MS]
            ideal[','.join(available) or 'none'] += 1
    for m in bracket:
        for key in ('active_begin', 'active_compute', 'entire_compute', 'active_done'):
            require(counts[m][key] == bracket[m][key], 'receipt-sensitive event')
    require(len(ages) == (64 if pause is None else 32), 'population')
    return dict(by_applied=counts, by_arrival=bracket,
                ns=dict(age=stats(ages), after_snapshot=stats(attempts), before_begin=stats(lead),
                        before_compute=stats(between), math=stats(works), gap=stats(missing)),
                hypothetical=dict(sufficient_grid_at_50ms=ideal, max_delay_exclusive_ns=stats(slack),
                                  covered_with_100ms=sum(x > 100*MS for x in slack)))


def main():
    require(sys.argv[1:] in ([], ['--write']), 'arguments')
    rows = load()
    result = dict(inputs=PINS, unit='nanoseconds', request=REQUEST, ttl=TTL,
                  groups={str(p) if p is not None else 'all': summarize(rows, p)
                          for p in (None, 0, 320)})
    for m in ('root', 'group', 'expiry_only'):
        for k, total in result['groups']['all']['by_applied'][m].items():
            require(total == sum(result['groups'][p]['by_applied'][m][k] for p in ('0', '320')),
                    'partition by pause')
    path = HERE / 'coverage305.json'
    serialized = json.dumps(result, indent=2, sort_keys=True) + '\n'
    if sys.argv[1:]:
        with path.open('x', encoding='utf8', newline='\n') as f:
            f.write(serialized)
    require(path.read_text('utf8') == serialized, 'recalculation')
    print('OK 32 pairs, 64 tasks, 128 notifications, all intervals checked')


if __name__ == '__main__':
    main()
