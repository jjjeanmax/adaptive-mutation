"""Post hoc r06 clean sensitivity to unknown methods, no timings or model changes."""
from collections import Counter, defaultdict
from decimal import Decimal
from itertools import product
from pathlib import Path
from random import Random
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import inputs308 as x
import capture308 as archive
from phase_gaps import GapModel
from phase_lane_forecast import CUTOFF

WINDOW = 2_000 * x.MS
LIMIT = 8
ABSTAIN = 6


def returns(src, row, audit):
    """Keep the original offline call associations only as prior methods."""
    known = {(slot, start): (method, end, status)
             for start, slot, method, end, status, *_ in row['calls']}
    x.check(len(known) == len(row['calls']))
    lines = [[], []]
    for c in sorted(src['clients'], key=lambda it: it['time_s']):
        slot = row['slots'][c['actor']]
        end_ns = Decimal(str(c['time_s'])) * 10**9
        start = round(end_ns - Decimal(str(c['latency_ms'])) * x.MS)
        end = round(end_ns)
        status = c['status']
        line = lines[slot]
        x.check(0 <= start < end and (not line or line[-1][1] < start))
        pair = known.pop((slot, start), None)
        if pair is not None:
            method, finish, saved = pair
            x.check((finish, saved) == (end, status))
        else:
            method = None
        line.append((start, end, method, status))
        audit['replies'] += 1
        audit['unmatched'] += method is None
    x.check(not known)
    return lines


def predict(model, prefix, t, current, extra):
    """No client reply at or after t. No phase, interval or target on this path."""
    lane = x.Dispatch()
    methods = iter(extra)
    for start, end, method, status in prefix:
        x.check(t - WINDOW <= start < end < t)
        if method is None:
            method = next(methods)
        lane.observe(end, start, method, status)
    x.check(next(methods, None) is None)
    f = lane.vector(t, current)
    if f is None:
        return ABSTAIN, 0
    p = model.score(f, 'observed').probabilities
    top = max(p)
    conf = round(top * 10000)
    return (p.index(top) if conf >= CUTOFF else ABSTAIN), conf


def enumerate_prior(model, prefix, t, current, saved, groups):
    raw = [item for item in prefix if item[2] is not None]
    x.check(predict(model, raw, t, current, ()) == saved)
    old = saved[0]
    n = len(prefix) - len(raw)
    last = raw[-1][1] if raw else -1
    after_last = sum(end > last and method is None for _, end, method, _ in prefix)
    keys = ['all', f'base_{old}', f'unknown_{n}']
    if n:
        keys.append('with_unknown')
    if n >= 2:
        keys.append('with_interior')
    if old not in (1, ABSTAIN):
        keys.append('wrong')
    for key in keys:
        g = groups[key]
        g['n'] += 1
        g['unknown_methods'] += n
        g[f'after_last_{after_last}'] += 1
        g[f'window_{n}'] += 1
        if n > LIMIT:
            g['over_limit'] += 1
            g['abstain'] += 1
    if n > LIMIT:
        return
    codes = [predict(model, prefix, t, current, choice)[0]
             for choice in product((0, 1), repeat=n)]
    x.check(len(codes) == 1 << n)
    unique = set(codes)
    same = codes[0] == codes[-1]
    consensus = codes[0] if len(unique) == 1 else ABSTAIN
    for key in keys:
        g = groups[key]
        g['assignments'] += len(codes)
        g['all_get_q1'] += codes[0] == 1
        g['all_post_q1'] += codes[-1] == 1
        g['edge_same'] += same
        g['edge_same_q1'] += same and codes[0] == 1
        g['edge_same_but_mixed'] += same and len(unique) != 1
        if same and len(unique) != 1:
            g[f'mixed_despite_edges_{codes[0]}'] += 1
        g['edge_q1_but_mixed'] += same and codes[0] == 1 and len(unique) != 1
        g['edge_wrong_single'] += same and codes[0] not in (1, ABSTAIN)
        g['interior_only_q1'] += 1 in unique and 1 not in (codes[0], codes[-1])
        g['q1_min'] += unique == {1}
        g['q1_max'] += 1 in unique
        g['rejected_by_all'] += unique == {ABSTAIN}
        g['mixed'] += len(unique) > 1
        g['wrong_single'] += consensus not in (1, ABSTAIN)
        g['abstain'] += consensus == ABSTAIN
        g['codes_' + ''.join(map(str, sorted(unique)))] += 1


def evaluate(root):
    trace = archive.path('r06', 'clean')
    pins = json.loads((HERE / 'pins308.json').read_bytes())
    for path in [trace, *(HERE / item for item in archive.FILES)]:
        x.check(x.sha(path) == pins[path.name])
    model = GapModel(json.loads(x.WEIGHTS.read_bytes())['models']['call']['weights'])
    data = trace.read_bytes()
    locked = archive.FMT.iter_unpack(zlib.decompress(data[32:]))
    digest = archive.sha256()
    offsets = Random(30601)
    audit = Counter()
    groups = defaultdict(Counter)
    for src in x.records(root, 'r06'):
        row = x.adapter(src, offsets.randrange(10))
        lines = returns(src, row, audit)
        used = set()
        audit['sessions'] += 1
        wanted = {i for i, v in enumerate(row['truth'])
                  if i and v['state'] == 1 and x.v.clock(v['time_s']) < row['stop'] * x.UNIT}
        for event, j in x.queries(row, 'clean'):
            digest.update(archive.WIRE.pack(*event))
            _, code, _, conf, _ = next(locked)
            if j is None:
                continue
            t, slot, method, _, _, _, phase, interval, *_ = row['calls'][j]
            if phase != 1 or interval not in wanted:
                continue
            wanted.remove(interval)
            audit['current_get'] += method == 0
            prefix = [item for item in lines[slot] if item[1] < t and item[0] >= t - WINDOW]
            used.update((slot, start) for start, _, prior, _ in prefix if prior is None)
            enumerate_prior(model, prefix, t, method, (code, conf), groups)
        x.check(not wanted)
        audit['distinct_unmatched_in_windows'] += len(used)
    x.check(next(locked, None) is None and data[:32] == digest.digest())
    x.check(audit['sessions'] == 216 and groups['all']['n'] == 879)
    x.check([groups[f'base_{k}']['n'] for k in (0, 1, 5, 6)] == [17, 821, 5, 36])
    # Independent choices per window give joint extrema only without shared unknowns.
    x.check(audit['distinct_unmatched_in_windows'] == groups['all']['unknown_methods'])
    for group in groups.values():
        x.check(group['q1_min'] + group['abstain'] + group['wrong_single'] == group['n'])
        x.check(group['q1_min'] <= group['q1_max'] <= group['n'])
    sources = [Path(__file__), HERE / 'pins308.json', HERE / 'inputs307.py',
               x.LAB / 'phase_gaps.py', x.LAB / 'phase_lane_forecast.py',
               x.LAB / 'phase_lane_links.py', x.WEIGHTS, trace]
    return dict(audit=audit, groups=groups, cutoff=CUTOFF, limit=LIMIT,
                pins={p.name: x.sha(p) for p in sources})


if __name__ == '__main__':
    result = evaluate(Path(sys.argv[1]))
    x.save(HERE / 'enum313.json', result)
    print(result['audit'])
    for name in ('all', 'with_interior', 'wrong'):
        print(name, result['groups'][name])
