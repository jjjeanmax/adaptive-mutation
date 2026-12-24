"""Independent exhaustive check of limits86.limits/assess/diagnose on synthetic inputs.

Exhaustive search over every threshold vector built from the distinct probabilities (plus +inf),
for shared, per-profile and uniform threshold families, in cut and delivered modes.
"""
import itertools
import random
import sys

import numpy as np

sys.path.insert(0, '.')
from limits86 import limits, assess, diagnose  # noqa: E402

LEVELS = [.55, .65, .75, .85, .95]


def make(rng, profiles, mode):
    groups = {}
    for g in range(profiles):
        rows = []
        for q in range(6):
            n = rng.choice([3, 5, 10, 20, 21, 25, 40, 41])
            for _ in range(n):
                r = rng.random()
                if r < mode['correct']:
                    leader = q
                    p = rng.choice(LEVELS[1:])
                elif r < mode['correct'] + mode['wrong']:
                    leader = rng.choice([k for k in range(6) if k != q])
                    p = rng.choice(LEVELS)
                else:
                    leader, p = 6, rng.choice(LEVELS)
                rows.append((q, leader, p, rng.random() < mode['timely']))
        rng.shuffle(rows)
        groups['g%d' % g] = rows
    return groups


def exhaustive(groups, delivered, vectors):
    names = list(groups)
    rows = [(gi, *r) for gi, g in enumerate(names) for r in groups[g]]
    G = len(names)
    gi = np.array([r[0] for r in rows])
    q = np.array([r[1] for r in rows])
    lead = np.array([r[2] for r in rows])
    p = np.array([r[3] for r in rows], dtype=float)
    ot = np.array([r[4] for r in rows], dtype=bool)
    n = np.zeros((G, 6), int)
    np.add.at(n, (gi, q), 1)
    good = (lead == q) & (ot | (not delivered))
    wrong = (lead != q) & (lead != 6)
    cell = gi * 6 + q
    Mc = np.zeros((len(rows), G * 6))
    Mc[np.arange(len(rows)), cell] = good
    Mw = np.zeros((len(rows), G * 6))
    Mw[np.arange(len(rows)), cell] = wrong
    leadc = np.where(lead == 6, 0, lead)
    out_c, out_w = [], []
    for s in range(0, len(vectors), 4096):
        T = vectors[s:s + 4096]
        ans = (p[None, :] >= T[:, leadc]) & (lead != 6)[None, :]
        out_c.append(ans.astype(float) @ Mc)
        out_w.append(ans.astype(float) @ Mw)
    C = np.vstack(out_c).reshape(-1, G, 6)
    W = np.vstack(out_w).reshape(-1, G, 6)
    need = (4 * n + 4) // 5
    okc = (C >= need[None]).reshape(len(vectors), -1)
    okw = (20 * W <= n[None]).reshape(len(vectors), -1)
    return names, n, C, W, okc.all(1), okw.all(1)


def run(seed, profiles, mode, delivered):
    rng = random.Random(seed)
    groups = make(rng, profiles, mode)
    vals = sorted({r[2] for g in groups.values() for r in g}) + [np.inf]
    vectors = np.array(list(itertools.product(vals, repeat=6)))
    names, n, C, W, okc, okw = exhaustive(groups, delivered, vectors)
    try:
        out = diagnose(groups, delivered)
    except ValueError as e:
        return ('error', str(e))
    feas = bool((okc & okw).any())
    uni = np.all(vectors == vectors[:, :1], axis=1)
    feas_u = bool((okc & okw & uni).any())
    res = dict(match_shared=out['feasible'] == feas)
    if 'shared' in out:
        res['match_uniform'] = out['feasible_uniform'] == feas_u
        # minimal exclusions under the 80 % constraint equal assess at shared caps
        sel = okc
        mins = W[sel].min(0)
        got = np.array([out['shared'][g]['excluded'] for g in names])
        res['min_shared'] = bool((mins == got).all())
        selu = okc & uni
        minu = W[selu].min(0)
        gotu = np.array([out['uniform'][g]['excluded'] for g in names])
        res['min_uniform'] = bool((minu == gotu).all())
    else:
        res['deficit_and_no_c_feasible'] = not bool(okc.any())
    # per-profile thresholds (profile-specific), check best minima
    for k, g in enumerate(names):
        loc = out['per_profile'][g]
        selp = (C[:, k, :] >= ((4 * n[k] + 4) // 5)[None]).all(1)
        if loc['deficits']:
            res['pp_deficit_' + g] = not bool(selp.any())
        else:
            res['pp_min_' + g] = bool((W[selp, k, :].min(0) == np.array(loc['best']['excluded'])).all())
    return feas, res


def main():
    modes = [dict(correct=.97, wrong=.02, timely=1.), dict(correct=.95, wrong=.04, timely=.99), dict(correct=.88, wrong=.04, timely=.97),
             dict(correct=.8, wrong=.03, timely=1.), dict(correct=.95, wrong=.02, timely=.95)]
    tally = {}
    bad = []
    feas_count = {True: 0, False: 0}
    for seed in range(int(sys.argv[1]) if len(sys.argv) > 1 else 120):
        for delivered in (False, True):
            mode = modes[seed % len(modes)]
            r = run(seed, 1 + seed % 3, mode, delivered)
            if r[0] == 'error':
                tally['error'] = tally.get('error', 0) + 1
                bad.append((seed, delivered, r))
                continue
            feas, res = r
            feas_count[feas] += 1
            for k, v in res.items():
                key = k.split('_g')[0]
                tally[key] = tally.get(key, 0) + int(v)
                tally[key + '_n'] = tally.get(key + '_n', 0) + 1
                if not v:
                    bad.append((seed, delivered, k))
    print('feasible/infeasible instances', feas_count)
    print(tally)
    print('disagreements', bad[:20])


if __name__ == '__main__':
    main()
