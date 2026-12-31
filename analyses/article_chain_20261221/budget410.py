"""Pre-specified service requirement, no new classifier or real callbacks."""
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
import sys
import warnings

import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp
from scipy.sparse import csc_matrix

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from score354 import ARCHIVE, adjudicate, require

Q = range(6)
N = (720,) + (288,) * 5
TARGET = tuple((4 * n + 4) // 5 for n in N)
CAP = tuple(n // 20 for n in N)
DELAYS = ('instant', '1ms', '5ms', '6ms', 'owner', 'twice', 'lost')


def rows():
    raw = adjudicate()
    with gzip.open(ARCHIVE / 'full/observed.jsonl.gz') as f:
        pairs = list(map(json.loads, f))
    require(len(raw) == 2 * len(pairs) == 4320)
    for i, row in enumerate(raw):
        pair = pairs[i // 2]
        t = pair['times']
        a, b = t['owner'][:2]
        # The controller brackets both calls. No subtraction across machines.
        require(a < b < t['pair'][0] and row['id'] == i and row['slack'] > 0)
        t0 = b - a
        kind, _, members = json.loads(row['old'])
        mechanism, = map(lambda q: int(q[1:]), kind)
        eligible, = [v[3] for v in members if v[0]]
        p = pair['input'][i % 2]
        require(eligible == (p['destination'] in p['eligible']))
        require(eligible != row['outside'])
        label = int(row['truth'][1:])
        require(label in (0, mechanism) and (eligible or label == mechanism))
        require(row['y']['boundary'] == (['q0', kind[0]] if eligible else kind))
        dt = (0, 1000000, 5000000, 6000000, t0, 2 * t0, None)
        row.update(label=label, kind=mechanism, ask=eligible, owner_ns=t0,
                   early={k: d is not None and d < row['slack']
                          for k, d in zip(DELAYS, dt, strict=True)})
        yield row


def totals(xs):
    histogram = Counter(x['label'] for x in xs)
    return tuple(histogram[i] for i in Q)


def simple(xs, delay):
    # The query selection itself has no access to the labels or the timing.
    calls = [r for r in xs if r['ask']]
    good = totals(r for r in xs if not r['ask'] or r['early'][delay])
    spare = [c - t for c, t in zip(good, TARGET)]
    require(totals(xs) == N)
    return dict(calls=totals(calls), correct=good, wrong=[0] * 6,
                margin=spare, meets_target=min(spare) >= 0)


def patterns(xs, key, delay):
    groups = defaultdict(list)
    for r in xs:
        groups[r[key]].append(r)
    require(len(groups) == (300 if key == 'new' else 150))
    # Pool only groups with the same option counts and the same mechanism.
    counts = Counter()
    for group in groups.values():
        mech, = {r['kind'] for r in group}
        require(len({r['ask'] for r in group}) == 1)
        n = totals(group)
        timely = totals(r for r in group if r['early'][delay])
        counts[mech, n, timely] += 1
    return counts


def solve(groups):
    # Columns: action multiplicities within identical count patterns.
    # A singleton not represented in the group is dominated by abstention.
    # Pure groups can be resolved without querying under hindsight.
    costs, correct, excluded, ids, upper = [], [], [], [], []
    for idx, ((mech, n, timely), count) in enumerate(groups.items()):
        for guess in ('all', 0, mech, 'ask'):
            if guess == 'ask':
                c, e = timely, (0,) * 6
            else:
                c = tuple(n[i] if guess == i else 0 for i in Q)
                e = tuple(n[i] if guess not in ('all', i) else 0 for i in Q)
            costs.append(sum(n) if guess == 'ask' else 0)
            correct.append(c)
            excluded.append(e)
            ids.append(idx)
            upper.append(count)
    sizes = list(groups.values())
    A = np.vstack((np.eye(len(sizes), dtype=int)[ids].T,
                   np.array(correct).T, np.array(excluded).T))
    lo = np.array(sizes + list(TARGET) + [0]*6)
    hi = np.array(sizes + list(N) + list(CAP))
    with warnings.catch_warnings():
        warnings.filterwarnings('ignore', message='Unrecognized options detected.*threads')
        opt = milp(costs, constraints=LinearConstraint(csc_matrix(A), lo, hi),
                   integrality=np.ones(len(costs)), bounds=Bounds(0, upper),
                   options=dict(mip_rel_gap=0.0, threads=1, time_limit=65))
    if opt.status == 2:
        return dict(feasible=False)
    if not opt.success:
        raise RuntimeError(opt.message)
    rounded = np.rint(opt.x).astype(int)
    used = int(np.dot(costs, rounded))
    require(np.max(np.abs(opt.x-rounded)) < 1e-5)
    require(np.all(rounded >= 0) and np.all(rounded <= upper))
    require(np.all(lo <= A @ rounded) and np.all(A @ rounded <= hi))
    require(abs(used - opt.fun) < 1e-5 and abs(used - opt.mip_dual_bound) < 1e-5)
    return dict(feasible=True, calls=used, dual=round(opt.mip_dual_bound))


def measure():
    all_rows = list(rows())
    main = [x for x in all_rows if x['selected']]
    require(totals(main) == N)
    result = dict(target=TARGET, cap=CAP, n=N, main=len(main), both=len(all_rows),
                  both_simple_calls=sum(x['ask'] for x in all_rows),
                  owner_ns=sorted(x['owner_ns'] for x in main)[0::len(main)-1],
                  trials={})
    for delay in DELAYS:
        trial = dict(fixed=simple(main, delay),
                     all_timely=sum(r['early'][delay] for r in main))
        for key in ('new', 'old'):
            trial[key] = solve(patterns(main, key, delay))
            if trial['fixed']['meets_target']:
                require(trial[key]['feasible'] and
                        trial[key]['calls'] <= sum(trial['fixed']['calls']))
        if trial['old']['feasible']:
            require(trial['new']['feasible'] and trial['new']['calls'] <= trial['old']['calls'])
        result['trials'][delay] = trial
        print(delay, trial['all_timely'], trial['fixed']['correct'],
              trial['new'].get('calls'), trial['old'].get('calls'), flush=True)
    return json.loads(json.dumps(result))


if __name__ == '__main__':
    report = measure()
    output = HERE / 'budget410.json'
    if output.exists():
        require(json.loads(output.read_bytes()) == report)
    else:
        with output.open('x', encoding='utf8', newline='\n') as f:
            json.dump(report, f, sort_keys=True, indent=1)
            f.write('\n')
