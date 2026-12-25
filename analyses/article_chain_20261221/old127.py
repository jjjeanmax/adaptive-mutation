"""Replay the frozen r04 fresh decisions, then score them on common queued clocks."""
from collections import Counter, defaultdict
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oldscore122 as s
from oldscore122 import o, STEP, STOP, TICKS, HERE, require, sha, z

ADDED = ('boundary', 'pause_only', 'expiry_only')
ALL = o.RULES + ADDED
FRESH = o.RULES.index('fresh')
FILES = ('old127.py', 'PLAN127.md', 'oldscore122.py', 'family122.py', 'stale117.py',
         '../../experiments/article2-attack-state-lab-v02/phase_boundary.py')


def source(mode):
    require(mode in o.m.MODES, 'mode')
    name = mode + '122_earlier'
    base = z.read(name)
    require(base['archive'] == o.earlier.PIN and base['mode'] == mode
            and base['files'] == o.pins() and base['names'] == list(o.RULES)
            and len(base['runs']) == 72, 'source trace')
    meta = dict(mode=mode, archive=base['archive'], names=list(ADDED),
                previous=sha(HERE/(name+'.json')), files={k: sha(HERE/k) for k in FILES})
    return base['runs'], meta


def request(message, fresh, last):
    # The r04 wire header advertises sources but lacks the service-head status.
    # A late delivery cannot prolong currency beyond its occurrence time.
    header, frame = message
    tick = header['tick']
    events = header['events']
    for e in events:
        a, b = e['occurred_s'], e['received_s']
        require(0 <= a <= b < tick/20, 'causal delivery')
        last = max(last, a)
    available = all(header['sources'].get(key) is True for key in ('http', 'auth', 'flow'))
    observed = available and last >= (tick-4)/20
    return [tick, events, frame, fresh, observed], last if available else -1


def seal(sign, rows, elapsed):
    item = [sign, o.encode(rows), o.encode(elapsed)]
    return [*item, sha256(o.pack(item)).hexdigest()]


def unpack(item):
    require(len(item) == 4 and sha256(o.pack(item[:3])).hexdigest() == item[3], 'seal')
    codes, times = o.decode(item[1]), o.decode(item[2])
    require(len(codes) == len(times) == len(TICKS)
            and all(type(t) is int and t > 0 for t in times), 'duration')
    for row in codes:
        require(type(row) is list and len(row) == len(ADDED)
                and all(type(k) is int and k in range(7) for k in row), 'boundary codes')
    return codes, times


def process(messages, baseline, engine):
    digest = sha256()
    rows, elapsed = [], []
    last = -1
    for message, (cut, _, choices) in zip(messages, baseline, strict=True):
        require(message[0]['tick'] * STEP == cut, 'tick')
        start = time.perf_counter_ns()
        args, last = request(message, choices[FRESH], last)
        wire = o.pack(args)
        result = engine.step(*z.parse(wire))
        reply = o.pack(result)
        require(z.parse(reply) == result, 'response')
        elapsed.append(time.perf_counter_ns()-start)
        digest.update(wire)
        digest.update(reply)
        rows.append(result)
    item = seal(digest.hexdigest(), rows, elapsed)
    unpack(item)
    return item


def load(name, meta):
    doc = z.read(name)
    require(all(doc[k] == v for k, v in meta.items()) and len(doc['runs']) == 72, 'binding')
    return doc['runs']


def measure(root, mode, write):
    from phase_boundary import Boundary, NAMES
    require(tuple(NAMES) == ADDED, 'rule order')
    base, meta = source(mode)
    name = mode + '127_earlier'
    dest = HERE/(name+'.json')
    require(not write or not dest.exists(), 'destination')
    saved = None if write else load(name, meta)
    records = o.earlier.read(root)
    out = []
    for i, (row, stream) in enumerate(zip(base, o.streams(records, mode), strict=True)):
        timeline, _ = s.reconstruct(row, stream)
        item = process(stream, timeline, Boundary())
        if saved is not None:
            unpack(saved[i])
            require(item[:2] == saved[i][:2], 'decision drift')
        out.append(item)
    require(len(out) == 72 and source(mode)[1] == meta, 'replay drift')
    if write:
        with dest.open('xb') as file:
            file.write(o.pack(dict(meta, runs=out)))
    print(mode, sha(dest))


def reconstruct(stream, old, saved):
    baseline, costs = s.reconstruct(old, stream)
    codes, extra = unpack(saved)
    last = -1
    free = 0
    digest = sha256()
    series = []
    for msg, (cut, _, prev), elapsed, values, overhead in zip(
            stream, baseline, costs, codes, extra, strict=True):
        args, last = request(msg, prev[FRESH], last)
        digest.update(o.pack(args))
        digest.update(o.pack(values))
        # Base time excludes waiting. Recompute the queue once from both costs.
        free = max(free, cut) + elapsed + overhead
        series.append((cut, free, prev+values))
    require(digest.hexdigest() == saved[0], 'input or decision drift')
    return series, [a+b for a, b in zip(costs, extra, strict=True)], extra


def stats(times):
    ordered = sorted(times)
    n = len(ordered)
    require(n == 25704, 'coverage')
    return dict(n=n, median=ordered[n//2-1:n//2+1], p95=ordered[(95*n-1)//100],
                maximum=ordered[-1])


def evaluate(root, mode):
    base, meta = source(mode)
    name = mode + '127_earlier'
    path = HERE/(name+'.json')
    pin = sha(path)
    saved = load(name, meta)
    records = o.earlier.read(root)
    ready, cost, extra = [], [], []
    for old, row, stream in zip(base, saved, o.streams(records, mode), strict=True):
        series, times, overhead = reconstruct(stream, old, row)
        ready.append(series)
        cost.extend(times)
        extra.extend(overhead)
    require(len(ready) == 72 and sha(path) == pin and source(mode)[1] == meta
            and z.read(mode+'122_older_result')['trace'] == meta['previous'], 'trace binding')
    distinct = o.earlier.verify(records, root)
    groups = {k: s.counts() for k in ALL}
    transitions = {k: defaultdict(Counter) for k in ALL}
    totals = {k: defaultdict(Counter) for k in ALL}
    alarms = {k: set() for k in ALL}
    family = defaultdict(set)
    delays = []
    for record, series in zip(records, ready, strict=True):
        family[record['family']].add(record['mode'])
        ref = z.stats.reference(record)
        delays.extend(at-t for t, at, _ in series)
        for pos, k in enumerate(ALL):
            calls = [(t, at, row[pos]) for t, at, row in series]
            if record['scenario'] == 0 and any(q not in (0, 6) for _, _, q in calls):
                alarms[k].add(record['run_id'])
            totals[k][record['family']].update(s.account(ref, calls, groups[k], transitions[k]))
    require(len(family) == 36 and all(v == {'mutated', 'static'} for v in family.values()),
            'paired streams')
    results = {}
    for k in ALL:
        v = s.describe(groups[k])
        v['transitions'] = dict(transitions[k])
        for prior in ('ten', 'fresh'):
            v['families_vs_'+prior] = s.differences(
                tuple(totals[k][i][x]-totals[prior][i][x] for x in ('correct', 'wrong')) for i in family)
        v['alarms'] = len(alarms[k])
        v['new_alarms_vs_fresh'] = len(alarms[k]-alarms['fresh'])
        require(v['request']['total'].total() == 25704
                and v['application']['total'].total() == 25632
                and v['receipt']['total'].total() == sum(at < STOP for row in ready for _, at, _ in row),
                'time denominator')
        results[k] = v
    return dict(archive=meta['archive'], trace=pin, mode=mode, previous=meta['previous'],
                distinct=distinct, results=results, extra_ns=stats(extra),
                processing_ns=dict(stats(cost), max_with_queue=max(delays),
                                   late=sum(t > s.DUE for t in delays)))


if __name__ == '__main__':
    root, mode, *flags = sys.argv[1:]
    require(flags in ([], ['--write'], ['--measure'], ['--measure', '--write']), 'flags')
    with localcontext() as ctx:
        ctx.prec = 60
        if '--measure' in flags:
            measure(Path(root), mode, '--write' in flags)
        else:
            result = evaluate(Path(root), mode)
            z.stats.write(mode+'127_older_result', result, flags)
            print(mode, result['processing_ns'])
