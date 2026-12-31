"""Retrospective GitLab/SAR negative control. Local projection in, aggregates out."""
from collections import Counter
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path


HERE = Path(__file__).parent
INPUT = (HERE / '../../experiments/article2-attack-state-lab-v02'
         / 'workflow_phase_link_public/parallel_binding/projection.json')
OUTPUT = HERE / 'external422b.json'
HASH = 'f1442315ec2578b49f4312a40c2e77be9e88a6b121480e56101697f4f56347eb'
SECOND = 1_000_000
LIMIT = 250_000
REGISTRY = 1_000
ERROR = SECOND + REGISTRY


def require(value):
    if not value:
        raise ValueError('inconsistent GitLab control')


def first_only(streams):
    """Only anonymous per-job tick streams. No starts, ends, sort by finish or last tick."""
    pairs = tuple(combinations(range(len(streams)), 2))
    joint = set()
    alerts = {}
    # Treat a second as a complete bucket. Results use its label, not a receipt time.
    for t in sorted(set().union(*streams)):
        for pair in pairs:
            if pair in alerts:
                continue
            i, j = pair
            a, b = t in streams[i], t in streams[j]
            if a and b:
                joint.add(pair)
            elif pair in joint and a != b:
                alerts[pair] = (j if a else i, t * SECOND)
    return alerts


def predict(groups):
    """Finish predicting every pair in every run before reading the boundaries."""
    prepared = []
    for scenario, runs in groups.items():
        for _, _, jobs, *_ in runs:
            streams = tuple(frozenset(job[3]) for job in jobs)
            require(len(streams) == 4 and all(streams))
            signals = first_only(streams)
            # The projection uses a shared whole-second origin. Neither that
            # offset nor reversing all job positions may change a prediction.
            reverse = tuple(frozenset(t + 103 for t in s) for s in reversed(streams))
            require(first_only(reverse) == {(3-j, 3-i): (3-k, t + 103 * SECOND)
                                            for (i, j), (k, t) in signals.items()})
            prepared.append((scenario, jobs, streams, signals))
    return prepared


def bound(gaps, n, margin):
    """Maximum interval overlap with inclusive endpoints. Return no offset."""
    ranges = [(d - margin, d + LIMIT + margin) for d in gaps]
    require(all(x > 0 and x <= y for x, y in ranges))
    # An optimum occurs at a left endpoint. Count starts before ends at ties.
    starts = Counter(x for x, _ in ranges)
    stops = Counter(y for _, y in ranges)
    active = maximum = capped = 0
    still_early = len(ranges)
    for t in sorted(starts.keys() | stops.keys()):
        active += starts[t]
        still_early -= starts[t]
        maximum = max(maximum, active)
        if 20 * still_early <= n:
            capped = max(capped, active)
        active -= stops[t]
    require(active == still_early == 0)
    # Direct enumeration at every starting edge, with no bucket rounding.
    overlaps = [(sum(a <= x <= b for a, b in ranges), sum(x < a for a, _ in ranges))
                for x in starts]
    require(maximum == max((v for v, _ in overlaps), default=0))
    require(capped == max((v for v, k in overlaps if 20 * k <= n), default=0))
    return dict(max_hits=maximum, max_hits_with_5pct_early=capped)


def score(prepared):
    stats = Counter()
    gaps, tails = [], []
    for _, jobs, streams, signals in prepared:
        stats['runs'] += 1
        stats['jobs'] += len(jobs)
        stats['samples'] += sum(map(len, streams))
        require(all(len(s) == len(j[3]) and all(j[1] <= t * SECOND < j[2] for t in s)
                    for j, s in zip(jobs, streams, strict=True)))
        stats['jobs_with_internal_holes'] += sum(max(s) - min(s) + 1 > len(s) for s in streams)
        occupied = set()
        for pair in combinations(range(len(jobs)), 2):
            i, j = pair
            # Separate verification of the streaming rule from complete sets.
            joint = streams[i] & streams[j]
            solo = [t for t in streams[i] ^ streams[j] if joint and t > min(joint)]
            signal = signals.get(pair)
            if solo:
                t = min(solo)
                require(signal == (j if t in streams[i] else i, t * SECOND))
                require(occupied.isdisjoint(pair))
                occupied.update(pair)
            else:
                require(signal is None)
            a, b = sorted(pair, key=lambda k: jobs[k][2])
            end, later = jobs[a][2], jobs[b][2]
            start = max(jobs[a][1], jobs[b][1])
            require(later - end > 2 * REGISTRY and abs(end - start) > 2 * REGISTRY)
            if start >= end:
                stats['sequential'] += 1
                stats['sequential_alerts'] += int(signal is not None)
                continue
            stats['parallel'] += 1
            tails.append(later - end)
            require(later - end > LIMIT + 2 * REGISTRY)
            stats['shared_seconds'] += int(bool(joint))
            first = min(streams[b]) * SECOND
            last = max(streams[b]) * SECOND
            for name, shift in (('nominal', 0), ('certain', ERROR)):
                prior = first + shift < end
                stats[name + '_bracket_end'] += int(prior and last - shift > end)
                stats[name + '_bracket_window'] += int(prior and last - shift > end + LIMIT)
                stats[name + '_after_window'] += int(last - shift > end + LIMIT)
            if signal is None:
                stats['silent'] += 1
                continue
            missing, moment = signal
            stats['alerts'] += 1
            stats['first_identity'] += int(missing == a)
            stats['early'] += int(moment < end)
            stats['early_certain'] += int(moment + ERROR < end)
            stats['timely'] += int(missing == a and end <= moment <= end + LIMIT and moment < later)
            stats['resumed'] += int(max(streams[missing]) * SECOND > moment)
            if missing == a:
                gaps.append(end - moment)
        stats['runs_with_alert'] += int(bool(occupied))
    require(stats['parallel'] + stats['sequential'] == 6 * stats['runs'])
    require(stats['alerts'] + stats['silent'] == stats['parallel'])
    if gaps:
        stats['lead_min_us'] = min(gaps)
        stats['lead_max_us'] = max(gaps)
    if tails:
        stats['neighbor_min_tail_us'] = min(tails)
    return dict(counts=dict(stats),
                constant_delay=bound(gaps, stats['parallel'], 0),
                relaxed_per_pair=bound(gaps, stats['parallel'], ERROR))


def calculate():
    raw = INPUT.read_bytes().replace(b'\r\n', b'\n')
    require(sha256(raw).hexdigest() == HASH)
    source = json.loads(raw)
    prepared = predict(source)
    return dict(source='https://doi.org/10.5281/zenodo.17175371', projection_sha256_lf=HASH,
                scope='Retrospective. SAR seconds are labels, not arrivals. No incident labels.',
                deadline_us=LIMIT, sar_shift_us=SECOND, registry_shift_us=REGISTRY,
                overall=score(prepared),
                scenarios={s: score([x for x in prepared if x[0] == s]) for s in source})


if __name__ == '__main__':
    result = calculate()
    if OUTPUT.exists():
        require(result == json.loads(OUTPUT.read_bytes()))
    else:
        with OUTPUT.open('x', encoding='utf-8', newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=2)
            f.write('\n')
    print(json.dumps(result['overall'], sort_keys=True))
