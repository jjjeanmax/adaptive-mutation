"""Aggregate already sealed two-worker predictions. No per-request output.

Resolve labels using full logs. The assigned-worker score is conditional on
retrospective resolution. A global minimum ("joint") has no conditional
score and is compared with the anonymous unions of the controls.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path

from score402 import damage, ref, require

HERE = Path(__file__).resolve().parent


def classify(arms):
    # The same small set of mask combinations occurs at many service events.
    # Cache only outcome vectors, never identifiers, routes or timestamps.
    @lru_cache(maxsize=4096)
    def outcomes(lane, target, forecasts, twin=None):
        require(len(forecasts) == len(arms) and (twin is None or lane == 1))

        def comparison(pair, other):
            a, b = pair[lane], pair[1-lane]
            c, d = (1, 0) if other is None else other
            u, v = a | b, c | d
            require(0 < u < 64 and 0 < v < 64)
            return (a == target and c == 1, not (a & target and c & 1),
                    u == target and v == 1, not (u & target and v & 1),
                    not (b or d), not (a and c))

        raw = [comparison(x, None if twin is None else twin[j])
               for j, x in enumerate(forecasts)]
        metrics = []
        for j, arm in enumerate(arms):
            joint = arm in ('joint', 'loss_joint')
            loss = arm.startswith('loss_')
            ctrl = arms.index('loss_graph' if loss else 'prev')
            path = arms.index('loss_paths' if loss else 'paths')
            index = 2 if joint else 0
            ok, ex = raw[j][index:index+2]
            right, bad = raw[ctrl][index:index+2]
            exact, err = raw[path][index:index+2]
            _, _, anon, anon_ex, unique, wrong = raw[j]
            require(joint or not wrong)
            metrics.append(dict(n=1, correct=ok, excluded=ex, anonymous=anon,
                                anonymous_ex=anon_ex, unique_lane=unique,
                                wrong_lane=wrong, both=unique and ok,
                                gain=ok and not right, loss=right and not ok,
                                added=ex and not bad, removed=bad and not ex,
                                paths_added=ex and not err,
                                paths_gain=ok and not exact, paths_loss=exact and not ok))
        return metrics

    return outcomes


def deadlines(truth, stamps, horizon, calls, out, worn, arms, groups):
    # As in 402, no observation within a segment still counts in n.
    for j, start in enumerate(stamps):
        if not j or start >= horizon:
            continue
        q = truth[j]['state']
        target = 1 << q
        edge = min(horizon, start+.25, stamps[j+1] if j+1 < len(stamps) else horizon)
        for col, arm in enumerate(arms):
            v = dict(n=1)
            if j in calls:
                i, t, when, ret, ambiguous = calls[j]
                if arm.startswith('loss_'):
                    when = worn.get(i, (None, float('inf')))[1]
                other, ans = out[i][col]
                ok = ans == target
                v.update(observed=1, window=int(t < edge),
                         anonymous=int((ans | other) == target and t < edge),
                         unique=int(ok and not other and t < edge),
                         wrong_lane=int(not ans))
                if arm not in ('joint', 'loss_joint'):
                    v.update(correct=int(ok), excluded=int(not ans & target),
                             conditional=int(ok and t < edge),
                             known=int(when < edge), linked=int(ok and when < edge),
                             before=int(ok and when < min(edge, ret)),
                             clean=int(ok and not ambiguous and when < min(edge, ret)))
            groups['actual'][arm].update(v)
            groups['actual_q'+str(q)][arm].update(v)


def block(row, rec, out, arms, counts, buckets, groups):
    events = ref.direct(row)
    clients = row['clients']
    clean = ref.compatibility(events, clients)
    worn = damage(events, clients)
    truth = row['truth']
    stamps = [v['time_s'] for v in truth]
    horizon = row['observation_end_s']
    returns = [[e['time_s'] for e in clients if e['actor'] == role] for role in ref.ACTORS]
    require(all(a == sorted(set(a)) for a in (stamps, *returns)))
    require(set(out) == {i for i, e in events.items() if e['received_s'] < horizon})
    routes = defaultdict(lambda: ([], []))
    lost, calls = set(), {}
    last = [-1, -1]
    prior = [None, None]
    checked = 0
    for i, forecasts in out.items():
        e = events[i]
        t = e['received_s']
        who, when = clean[i]
        z = bisect_right(stamps, t)-1
        require(z >= 0)
        if who not in ref.ACTORS:
            require(i not in worn)
            lost.add(z)
            continue
        lane = ref.ACTORS.index(who)
        q = truth[z]['state'] if lane else 0
        r = rec['rows'][checked]
        checked += 1
        require([e['target'], e['method'], e['path'], e['status'], who, q, t] == r[:2]+r[3:])
        require(when >= t)
        if i in worn:
            require(worn[i][0] == who and worn[i][1] >= when)
        else:
            counts['new_unbound'] += 1
        rank = bisect_right(returns[lane], t)
        require(last[lane] < rank)
        if lane and z not in calls:
            calls[z] = i, t, when, returns[lane][rank], z in lost
        key = lane, 1 << q, tuple(map(tuple, forecasts))
        tags = ['all', 'q'+str(q)]
        if not lane:
            tags.append('routine')
        elif q == 0:
            tags.append('prep')
        if prior[lane] is not None and prior[lane] != q:
            tags.extend(('transition', 'to_q'+str(q)))
        if rank > last[lane]+1:
            tags.extend(('after_gap', 'gap_other' if lane else 'gap_routine'))
        for tag in tags:
            buckets[tag][key] += 1
        prior[lane], last[lane] = q, rank
        routes[r[0], r[1], r[3]][lane].append(key)
    require(checked == len(rec['rows']) and len(out)-checked == rec['miss'])
    counts.update(records=1, bound=checked, unbound=len(out)-checked)
    # Pair by occurrence number on each route, independently of interleaving.
    for first, second in routes.values():
        for (_, _, twin), key in zip(first, second):
            pair = (*key, twin)
            buckets['pairs'][pair] += 1
            if key[1] != 1:
                buckets['diff'][pair] += 1
    deadlines(truth, stamps, horizon, calls, out, worn, arms, groups)


def check(archives, counts):
    ref402 = json.loads((HERE/'results402.json').read_bytes())
    for name in ('r04', 'r05', 'r06'):
        require(counts[name] == ref402['counts'][name])
        for tag, old in ref402['archives'][name].items():
            for new, base in (('prev', 'prev'), ('graph', 'graph'), ('loss_graph', 'loss')):
                v = archives[name][tag][new]
                for metric in ('n', 'correct', 'excluded', 'anonymous', 'anonymous_ex',
                               'unique_lane', 'both', 'window', 'observed', 'conditional',
                               'known', 'linked', 'before', 'clean', 'unique'):
                    if metric in old[base]:
                        require(v[metric] == old[base][metric])
    ref405 = json.loads((HERE/'results405c.json').read_bytes())['results']['full']
    for tag in ('all', 'routine', 'after_gap', 'transition', 'pairs', 'diff'):
        prev = ref405['switch' if tag == 'transition' else tag]['base']
        require(archives['total'][tag]['prev']['n'] == prev['n'])


def score(rows, summary, arms):
    groups = defaultdict(lambda: defaultdict(lambda: defaultdict(Counter)))
    counts = defaultdict(Counter)
    buckets = defaultdict(lambda: defaultdict(Counter))
    outcomes = classify(tuple(arms))
    for name, _, row, rec, out in rows:
        block(row, rec, out, arms, counts[name], buckets[name], groups[name])
    require(set(buckets) == {'r04', 'r05', 'r06'})
    # Exact repeated inputs contribute with multiplicity. Avoid a 15-arm
    # expansion for each of the 200k individual calls and each grouping.
    for name, archive in buckets.items():
        counts['total'].update(counts[name])
        for tag, bucket in archive.items():
            dest = groups[name][tag]
            for key, n in bucket.items():
                for arm, v in zip(arms, outcomes(*key), strict=True):
                    dest[arm].update({k: n*x for k, x in v.items()})
        for tag, by_arm in groups[name].items():
            for arm, stats in by_arm.items():
                groups['total'][tag][arm].update(stats)
    check(groups, counts)
    return dict(summary=summary, counts=counts, archives=groups)
