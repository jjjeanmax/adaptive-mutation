"""Sample-size calculation for the blind-set plan (P2, m53). Pure arithmetic, no data.

Criterion per class per condition: pooled share of timely correct unambiguous answers >= 0.80
and share of answers excluding the truth <= 0.05. Pass of the whole check requires every cell.
"""
import json, math, sys
from scipy.stats import binom, betabinom
import numpy as np

HIT, EXC = 0.80, 0.05


def pass_hit_exact(n, p):
    k = math.ceil(HIT * n - 1e-12)
    return float(binom.sf(k - 1, n, p))


def pass_exc_exact(n, e):
    k = math.floor(EXC * n + 1e-12)
    return float(binom.cdf(k, n, e))


def bb_sum_pmf(K, m, p, rho):
    """pmf of the sum over K units of beta-binomial(m) with mean p and ICC rho."""
    if rho <= 0:
        return binom.pmf(np.arange(K * m + 1), K * m, p)
    s = (1 - rho) / rho
    a, b = p * s, (1 - p) * s
    one = betabinom.pmf(np.arange(m + 1), m, a, b)
    out = np.array([1.0])
    for _ in range(K):
        out = np.convolve(out, one)
    return out


def pass_hit_cluster(K, m, p, rho):
    pmf = bb_sum_pmf(K, m, p, rho)
    k = math.ceil(HIT * K * m - 1e-12)
    return float(pmf[k:].sum())


def pass_exc_cluster(K, m, e, rho):
    pmf = bb_sum_pmf(K, m, e, rho)
    k = math.floor(EXC * K * m + 1e-12)
    return float(pmf[:k + 1].sum())


res = {}
# 1. exact binomial for independent units (one window per unit per class)
ns = [20, 30, 40, 50, 60, 80, 100, 150, 200, 250, 300, 400]
ps = [0.75, 0.80, 0.85, 0.875, 0.90]
res['exact_hit'] = {n: {p: round(pass_hit_exact(n, p), 4) for p in ps} for n in ns}
es = [0.01, 0.02, 0.03, 0.04, 0.05, 0.08]
res['exact_exc'] = {n: {e: round(pass_exc_exact(n, e), 4) for e in es} for n in ns}


def smallest(pred, lo=5, hi=3000):
    for n in range(lo, hi + 1):
        if pred(n):
            return n
    return None

# minimal n where pass prob for true p >= target; and where pass prob for 0.75 <= alpha
targets = {}
for p in (0.85, 0.875, 0.90):
    for t in (0.8, 0.9, 0.99):
        # require monotone-ish: take smallest n such that all n'>=n up to n+20 satisfy
        targets[f'p={p},P>={t}'] = smallest(lambda n: all(pass_hit_exact(j, p) >= t for j in range(n, n + 21)))
for a in (0.2, 0.1, 0.05):
    targets[f'p=0.75,P<={a}'] = smallest(lambda n: all(pass_hit_exact(j, 0.75) <= a for j in range(n, n + 21)))
res['exact_targets'] = targets

# joint over cells (independent cells approximation)
res['joint_note'] = 'P(all cells) = product; for C cells with equal per-cell P: P**C'
res['joint'] = {c: {pc: round(pc ** c, 4) for pc in (0.8, 0.9, 0.95, 0.99, 0.995)} for c in (18, 24)}

# 2. clustered: K units, m windows per unit per class, ICC rho
grid = []
for rho in (0.1, 0.3, 0.5):
    for m in (5, 10):
        for K in (20, 40, 60, 80, 120, 160):
            row = dict(rho=rho, m=m, K=K, windows=K * m, deff=round(1 + (m - 1) * rho, 2),
                       n_eff=round(K * m / (1 + (m - 1) * rho), 1))
            for p in (0.75, 0.85, 0.90):
                row[f'hit_{p}'] = round(pass_hit_cluster(K, m, p, rho), 4)
            for e in (0.02, 0.03):
                row[f'exc_{e}'] = round(pass_exc_cluster(K, m, e, rho), 4)
            grid.append(row)
res['cluster'] = grid

json.dump(res, open(sys.argv[1], 'w', encoding='utf-8'), indent=1, ensure_ascii=False)
for k, v in targets.items():
    print(k, v)
for c in (18, 24):
    print('joint', c, res['joint'][c])
for n in ns:
    print('exact', n, res['exact_hit'][n], res['exact_exc'][n])
for r in grid:
    print(r)
