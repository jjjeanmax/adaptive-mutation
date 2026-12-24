"""Compare lag86.age_table with an independent per-cut computation on synthetic runs."""
from collections import Counter
from decimal import Decimal
import random
import sys

sys.path.insert(0, '.')
import cadence85  # noqa: E402
from lag86 import age_table  # noqa: E402

GRID = cadence85.GRID


def D(x):
    return Decimal(str(x)) * 1_000_000_000


def synth(seed):
    rng = random.Random(seed)
    records, trace = [], []
    for k in range(216):
        profile = cadence85.PROFILES[k // 72]
        truth = [dict(time_s=0.0, state=0)]
        t = 0.0
        while True:
            # some changes exactly on the grid, some just after a cut, some short
            t += rng.choice([0.05, 0.15, 0.2, 0.37, 0.6, 1.3, 2.9])
            if rng.random() < .2:
                t = round(round(t / .2) * .2, 10)
            if t >= 24.5:
                break
            if t <= truth[-1]['time_s']:
                continue
            truth.append(dict(time_s=t, state=rng.randrange(6)))  # repeated states allowed (merged)
        events = []
        for e in range(rng.randrange(20, 160)):
            x = rng.uniform(0, 24)
            if rng.random() < .1:  # exactly on a reference change or a cut
                x = rng.choice([r['time_s'] for r in truth] + GRID[:5])
            events.append(dict(received_s=x))
        obs = [[1_000_000, rng.choice(range(7))] for _ in GRID]
        rid = 'run%03d' % k
        records.append(dict(run_id=rid, profile=profile, truth=truth, events=events, family='f', scenario=1))
        trace.append([rid, obs])
    return records, dict(runs=trace)


def independent(records, trace):
    out = {}
    for r, (_, obs) in zip(records, trace['runs']):
        truth = sorted(r['truth'], key=lambda x: x['time_s'])
        rec = sorted(D(e['received_s']) for e in r['events'])
        for g, (_, call) in zip(GRID, obs):
            t = D(g)
            before = [x for x in truth if D(x['time_s']) < t]
            q = before[-1]['state']
            j = len(before) - 1
            while j > 0 and truth[j - 1]['state'] == q:
                j -= 1
            start = D(truth[j]['time_s'])
            prev = truth[j - 1]['state'] if j > 0 else None
            age = t - start
            band = 'early' if age <= Decimal(200_000_000) else 'middle' if age <= Decimal(800_000_000) else 'late'
            empty = not any(start <= x < t for x in rec)
            c = out.setdefault((r['profile'], q, band), Counter())
            c['total'] += 1
            c['just_changed'] += prev is not None
            c['no_arrival'] += empty
            c['correct'] += call == q
            c['unknown'] += call == 6
            c['wrong'] += call not in (q, 6)
            c['wrong_no_arrival'] += empty and call not in (q, 6)
            c['previous_phase'] += call == prev
    return out


def main():
    bad = 0
    for seed in range(int(sys.argv[1]) if len(sys.argv) > 1 else 3):
        records, trace = synth(seed)
        cadence85.TRACES['T'] = trace
        try:
            got = age_table(records, 'T')
        except ValueError as e:
            print('seed', seed, 'lag86 raised', e)
            bad += 1
            continue
        exp = independent(records, trace)
        for p, rows in got.items():
            for q, bands in enumerate(rows):
                for b, c in bands.items():
                    e = exp.get((p, q, b), Counter())
                    if {k: v for k, v in c.items() if v} != {k: v for k, v in e.items() if v}:
                        bad += 1
                        print('mismatch', seed, p, q, b, dict(c), dict(e))
        early = sum(c['total'] for (p, q, b), c in exp.items() if b == 'early')
        print('seed', seed, 'early windows', early, 'mismatches so far', bad)
    print('total mismatches', bad)


if __name__ == '__main__':
    main()
