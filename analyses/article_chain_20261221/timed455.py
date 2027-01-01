"""Retrospective compatibility audit of the frozen 454 replay, no live prediction.

Filter the existing graph only after every possible prediction is computed.
The filter never sees a phase label. All stored outputs are aggregate counts.
"""
from bisect import bisect_right
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from bounds454 import graph, bounds, render, LEN, prepare, BASE, require, sequence, c, load
from capture447e import examples
from phase_marginal447 import Counts
from side440 import ns, elapsed

TOLERANCE_NS = 1000
KEYS = ('n', 'available', 'bound', 'miss_bound', 'margin_bound', 'safety_bound')


def fits(event, reply, previous):
    # occurred - latency is an upper bound on the start of server processing.
    # The client's reply time minus its latency is NOT its request start.
    latest = ns(event['occurred_s']) - elapsed(event)
    return (event['status'] == reply['status']
            and previous <= latest + TOLERANCE_NS
            and ns(event['received_s']) - latest <= elapsed(reply) + TOLERANCE_NS)


def restrict(row, seq, frames, stats):
    """Keep only feasible orientations. Retain all other edges verbatim."""
    links = c.ref.compatibility(c.ref.direct(row), row['clients'])
    end = row['observation_end_s']
    prev = dict.fromkeys(c.ref.ACTORS, 0)
    known, disputed, returned = {}, [], []
    count = Counter()
    fixed, ambiguous = {}, set()
    for pos, (t, i, event) in enumerate(seq):
        if i is not None:
            actor = links[i][0]
            if actor in prev:
                require(actor not in known and not disputed)
                known[actor] = event
                if t < end:
                    fixed[pos] = c.ref.ACTORS.index(actor)
                    count['known'] += 1
            else:
                require(not known and not returned)
                disputed.append((pos, event))
            continue
        actor = event['actor']
        if actor in known:
            require(fits(known.pop(actor), event, prev[actor]))
            prev[actor] = ns(t)
            continue
        require(len(disputed) == 2)
        returned.append(event)
        if len(returned) < 2:
            continue
        require({r['actor'] for r in returned} == set(c.ref.ACTORS))
        keep = [order for order in (returned, returned[::-1])
                if all(fits(x, r, prev[r['actor']])
                       for (_, x), r in zip(disputed, order, strict=True))]
        require(keep)
        inside = [x['received_s'] < end for _, x in disputed]
        require(inside[0] == inside[1])
        if inside[0]:
            (p, x), (s, y) = disputed
            ambiguous.update((p, s))
            count['pairs'] += 1
            same = c.operation(x) == c.operation(y)
            if len(keep) == 1:
                for (j, _), r in zip(disputed, keep[0], strict=True):
                    fixed[j] = c.ref.ACTORS.index(r['actor'])
                count['resolved'] += 1
                count['resolved_same_kind'] += same
            else:
                count['open'] += 1
                count['open_same_kind'] += same
        for r in returned:
            prev[r['actor']] = ns(r['time_s'])
        disputed, returned = [], []
    require(not known and not disputed and not returned)

    # Recount complete paths after filtering, including histories that merged.
    # On a free pair each first choice must admit the opposite second choice.
    ways = Counter({0: 1})
    held = {}
    for pos, ((t, i, _), (pred, edges)) in enumerate(zip(seq, frames, strict=True)):
        if i is None or t >= end:
            require(all(a == b for a, _, b in edges))
            continue
        if pos in fixed:
            if pos in ambiguous:
                edges = [e for e in edges if e[1] == fixed[pos]]
                frames[pos] = pred, edges
            require(all(j == fixed[pos] for _, j, _ in edges))
        nxt = Counter()
        choices = Counter()
        for a, j, b in edges:
            if a in ways:
                nxt[b] += ways[a]
                choices[a, j] += 1
        require(nxt)
        if pos in fixed:
            require(choices == Counter((a, fixed[pos]) for a in ways))
        elif not held:
            require(choices == Counter((a, j) for a in ways for j in (0, 1)))
            for a, j, b in edges:
                if a in ways:
                    require(held.setdefault(b, 1-j) == 1-j)
        else:
            require(choices == Counter((a, held[a]) for a in ways))
            held.clear()
        ways = nxt
    require(not held and sum(ways.values()) == 2**count['open'])
    stats.update(count)
    return ambiguous


def diagnose(row, seq, disputed, k, predict, training, errors):
    """Explain exclusions on the two original 454 assignments, before filtering."""
    links = c.ref.compatibility(c.ref.direct(row), row['clients'])
    stamps = [s['time_s'] for s in row['truth']]
    for flip, label in enumerate(('primary', 'alternate')):
        out = errors[label]
        h = ()
        last, j, side = -1, 0, flip
        for pos, (t, i, event) in enumerate(seq):
            if i is None or t >= row['observation_end_s']:
                continue
            unknown = pos in disputed
            if unknown:
                lane, side = side, 1-side
            else:
                lane = c.ref.ACTORS.index(links[i][0])
            visible = (j+k) % 32 >= 4
            j += 1
            if not lane:
                continue
            op = c.operation(event)
            prefix = tuple((x, z) for x, z, _ in h)
            mask = predict(prefix, op) if visible else 63
            z = bisect_right(stamps, t) - 1
            q = row['truth'][z]['state']
            first = z > 0 and last != z and t < stamps[z] + .25
            last = z
            if q in (3, 4):
                group = ('current' if unknown else
                         'history_only' if any(u for _, _, u in h) else 'neither')
                kinds = tuple(x for x, _ in prefix)
                code = prefix[-1][1] if prefix else None
                counts = training.get((kinds, code)) or training.get((kinds, None))
                for tag in ([f'q{q}', f'first_q{q}'] if first else [f'q{q}']):
                    part = out[tag][group]
                    part['n'] += 1
                    if not mask & (1 << q):
                        part['e'] += 1
                        part['fallback_e'] += int(not counts or op not in counts)
            h = h[-2:] + ((op, event['status'], unknown),)


def audit():
    model = prepare()
    training = Counts((tuple(x for x, _ in h), h[-1][1] if h else None, op, q)
                      for h, op, q in examples()).table

    @lru_cache(maxsize=16384)
    def predict(h, op):
        return model.issue(h, h, op)[BASE]

    stats, sums = {}, {}
    errors = {label: {tag: {g: dict(n=0, e=0, fallback_e=0)
                           for g in ('current', 'history_only', 'neither')}
                      for tag in ('q3', 'q4', 'first_q3', 'first_q4')}
              for label in ('primary', 'alternate')}
    for k, (src, _, row, _) in enumerate(c.inputs(False)):
        seq = sequence(row)
        frames, _, pairs = graph(row, seq, k, predict)
        counts = Counter(sessions=1)
        disputed = restrict(row, seq, frames, counts)
        require(len(disputed) == 2*pairs)
        diagnose(row, seq, disputed, k, predict, training, errors)
        interval = bounds(row, frames)
        for group in (src, 'total'):
            stats.setdefault(group, Counter()).update(counts)
            dest = sums.setdefault(group, [[0]*LEN, [0]*LEN])
            for j in range(2):
                dest[j] = list(map(int.__add__, dest[j], interval[j]))
    original = load('bounds454.json')['scores']
    reference = load('results454.json')
    cross = load('side440.json')['closed_pairs']
    all_counts = stats['total']
    require(all_counts['sessions'] == 276 and all_counts['known'] == 202466)
    require(all_counts['pairs'] == cross['pairs'] == 1160)
    require(all_counts['resolved'] == cross['timed413_1'] == 123)
    require(all_counts['open'] == cross['timed413_2'] == 1037)
    for label, series in errors.items():
        for tag, parts in series.items():
            ref = reference[label]['total']['recover'][tag]
            require(sum(p['n'] for p in parts.values()) == ref['available'])
            require(sum(p['e'] for p in parts.values()) == ref['e'])
    scores = {}
    for src, interval in sums.items():
        scores[src] = {}
        for tag, vals in render(interval).items():
            scores[src][tag] = {m: vals[m] for m in KEYS}
            for m in KEYS:
                lo, hi = original[src][tag][m]
                require(lo <= vals[m][0] <= vals[m][1] <= hi)
    return dict(tolerance_ns=TOLERANCE_NS, counts=stats, scores=scores,
                original_exclusions=errors)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'], ['--verify']))
    result = audit()
    if sys.argv[1] == '--collect':
        with (HERE/'timed455.json').open('x', encoding='utf8', newline='\n') as f:
            json.dump(result, f, indent=1, sort_keys=True)
            f.write('\n')
    require(load('timed455.json') == result)
    print(result['counts']['total'])
