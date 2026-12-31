"""Evaluate sealed two-line predictions. No individually linked data leave memory.

An exact phase, an exact owner and both together are different outcomes.
For matched pairs require both answers to be right. 'wrong' counts a unique
incorrect assignment on either member, even if the other member abstained.
'unique' requires a unique assignment on both. Unbound calls have no label.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path

from capture402 import operation
from score402 import damage, ref, require

HERE = Path(__file__).resolve().parent
MODES = ('odds', 'loss_odds')
CUTS = tuple(i/10 for i in range(1, 10))
FIELDS = ('phase', 'excluded', 'strict', 'wrong', 'lucky', 'unique', 'strict_gain',
          'strict_loss', 'added', 'new_wrong', 'step_gain', 'step_loss')


def calibration():
    return {group: {a: [dict(n=0, sum_prob=0., sum_true=0, squared=0.)
                        for _ in range(10)] for a in MODES}
            for group in ('all', 'diff')}


def record(bins, lane, probs):
    # Probability of the actual call belonging to anonymous lane zero.
    truth = int(lane == 0)
    for arm, p in zip(MODES, probs, strict=True):
        require(type(p) in (float, int) and 0 <= p <= 1)
        b = bins[arm][bisect_right(CUTS, p)]
        b['n'] += 1
        b['sum_prob'] += p
        b['sum_true'] += truth
        b['squared'] += (p-truth)**2


def classify(arms):
    refs = [(arms.index('loss_joint' if a.startswith('loss_') else 'joint'),
             arms.index('loss_step' if a.startswith('loss_') else 'step')) for a in arms]

    @lru_cache(maxsize=4096)
    def outcomes(lane, target, forecasts, twin=None):
        require(len(forecasts) == len(arms) and (twin is None or
                (lane == 1 and len(twin) == len(arms) and target != 1)))

        def compare(pair, other):
            a, b = pair[lane], pair[1-lane]
            c, d = (1, 0) if other is None else other
            u, v = a | b, c | d
            require(0 < u < 64 and 0 < v < 64)
            phase = u == target and v == 1
            excluded = not (u & target and v & 1)
            strict = phase and not (b or d)
            wrong = not (a and c)
            unique = not (a and b) and not (c and d)
            return phase, excluded, strict, wrong, unique

        raw = [compare(pair, None if twin is None else twin[j])
               for j, pair in enumerate(forecasts)]
        metrics = []
        for (phase, ex, strict, wrong, unique), (base, step) in zip(raw, refs, strict=True):
            _, b_ex, b_ok, b_wrong, _ = raw[base]
            s_ok = raw[step][2]
            metrics.append(dict(n=1, phase=phase, excluded=ex, strict=strict,
                                wrong=wrong, lucky=phase and wrong, unique=unique,
                                strict_gain=strict and not b_ok, strict_loss=b_ok and not strict,
                                added=ex and not b_ex, new_wrong=wrong and not b_wrong,
                                step_gain=strict and not s_ok, step_loss=s_ok and not strict))
        return metrics

    return outcomes


def deadlines(truth, stamps, horizon, calls, arms, groups, outcomes):
    # Calls missing or too late contribute to n and never to a success count.
    empty = dict.fromkeys(FIELDS, 0)
    for j, start in enumerate(stamps):
        if not j or start >= horizon:
            continue
        q = truth[j]['state']
        edge = min(horizon, start+.25, stamps[j+1] if j+1 < len(stamps) else horizon)
        t, earlier, key = calls.get(j, (horizon, False, None))
        visible = t < edge
        metrics = outcomes(*key) if visible else (empty,)*len(arms)
        for arm, v in zip(arms, metrics, strict=True):
            a = dict(v, n=1, observed=int(j in calls), window=int(visible),
                     earlier=int(visible and earlier), clean=int(v['strict'] and not earlier))
            groups['actual'][arm].update(a)
            groups['actual_q'+str(q)][arm].update(a)


def block(row, rec, out, arms, counts, buckets, groups, bins, outcomes):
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
    prev_time = -float('inf')
    for i, (forecasts, probs) in out.items():
        e = events[i]
        t = e['received_s']
        require(prev_time < t)
        prev_time = t
        who, when = clean[i]
        z = bisect_right(stamps, t)-1
        require(z >= 0)
        if who not in ref.ACTORS:
            require(i not in worn)
            lost.add(z)
            for arm, (a, b) in zip(arms, forecasts, strict=True):
                require(0 < (a | b) < 64)
                groups['unbound'][arm].update(n=1, unique=int(not (a and b)),
                                              singleton=int((a | b).bit_count() == 1))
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
        key = lane, 1 << q, tuple(map(tuple, forecasts))
        if lane and z not in calls:
            calls[z] = t, z in lost, key
        tags = ['all', 'q'+str(q)]
        if not lane:
            tags.append('routine')
        if prior[lane] is not None and prior[lane] != q:
            tags.extend(('transition', 'to_q'+str(q)))
        if rank > last[lane]+1:
            tags.append('after_gap')
        for tag in tags:
            buckets[tag][key] += 1
        record(bins['all'], lane, probs)
        prior[lane], last[lane] = q, rank
        routes[r[0], r[1], r[3]][lane].append((key, probs, operation(e)))
    require(checked == len(rec['rows']) and len(out)-checked == rec['miss'])
    counts.update(records=1, bound=checked, unbound=len(out)-checked)
    # Match before filtering on phase, so the occurrence numbers stay fixed.
    for first, second in routes.values():
        for ((_, _, twin), left, op0), (key, right, op1) in zip(first, second):
            require(op0 == op1)
            if key[1] != 1:
                buckets['diff'][(*key, twin)] += 1
                record(bins['diff'], 0, left)
                record(bins['diff'], 1, right)
    deadlines(truth, stamps, horizon, calls, arms, groups, outcomes)


def check(groups, counts, reliability):
    old = json.loads((HERE/'results406.json').read_bytes())
    require(counts == old['counts'])
    for name, archive in groups.items():
        for tag, by_arm in archive.items():
            if tag == 'unbound':
                require(all(s['n'] == counts[name]['unbound'] for s in by_arm.values()))
                continue
            for arm in ('joint', 'loss_joint'):
                s = by_arm[arm]
                prev = old['archives'][name][tag][arm]
                require(s['n'] == prev['n'] and s['phase'] == prev.get('anonymous', 0))
                if tag.startswith('actual'):
                    require(s['strict'] == prev.get('unique', 0))
                    require(s['observed'] == prev.get('observed', 0) and
                            s['window'] == prev.get('window', 0))
                else:
                    require(s['strict'] == prev['both'] and s['excluded'] == prev['anonymous_ex'])
                    require(s['wrong'] == prev['wrong_lane'])
        for arm in MODES:
            all_calls = reliability[name]['all'][arm]
            pairs = reliability[name]['diff'][arm]
            require(sum(b['n'] for b in all_calls) == counts[name]['bound'])
            require(sum(b['sum_true'] for b in all_calls) == archive['routine'][arm]['n'])
            require(sum(b['n'] for b in pairs) == 2*archive['diff'][arm]['n'])
            require(sum(b['sum_true'] for b in pairs) == archive['diff'][arm]['n'])
        for arm in ('op_all', 'op_mode'):
            require(archive['diff'][arm]['phase'] == 0)


def score(rows, summary, arms):
    groups = defaultdict(lambda: defaultdict(lambda: defaultdict(Counter)))
    counts = defaultdict(Counter)
    reliability = defaultdict(calibration)
    buckets = defaultdict(lambda: defaultdict(Counter))
    outcomes = classify(tuple(arms))
    for name, _, row, rec, out in rows:
        block(row, rec, out, arms, counts[name], buckets[name], groups[name],
              reliability[name], outcomes)
    require(set(buckets) == {'r04', 'r05', 'r06'})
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
        for tag, modes in reliability[name].items():
            for arm, bins in modes.items():
                for dest, b in zip(reliability['total'][tag][arm], bins, strict=True):
                    for k, x in b.items():
                        dest[k] += x
    check(groups, counts, reliability)
    return dict(summary=summary, counts=counts, archives=groups, reliability=reliability)
