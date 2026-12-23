"""Upper bounds for the four cost components and exact binomial limits.

Standard library only.  Nothing here reads data; see reliability.py.

Methods (each returns four numbers: new errors, p95 latency in ms, CPU in
percent, readiness time in seconds; math.inf means "no finite bound"):

  fixed_margin   (a) a fixed relative margin over the calibration mean or the
                     last calibration value;
  envelope       (b) the rule of the lab runner, "calibration maximum plus an
                     add-on", reproduced from runner.py (v1: r01-r03,
                     v2: r04-r08);
  conformal      (d) split conformal upper bound: the order statistic with
                     rank ceil((n+1)*level) of the calibration values.  Own
                     implementation from the published description (Vovk,
                     Gammerman, Shafer 2005; Lei et al. 2018,
                     doi 10.1080/01621459.2017.1307116; Angelopoulos, Bates,
                     arXiv 2107.07511).  It is not a run of anybody's code;
  conformal_joint    the same order statistic applied to one score per window,
                     max_j X_j / scale_j, so that the level refers to all four
                     components at once.

Method (c), the forecast recorded by the series, is read from the data.

group_spread is a calculation model (a between-group standard error); it is
labelled as such wherever it is printed.
"""
import functools
import math

METRICS = ("errors", "p95_ms", "cpu_pct", "ready_s")
# Fixed normalisation of the joint score (the "loose" limit profile of the lab plans).
JOINT_SCALE = (20.0, 100.0, 100.0, 0.75)
RULE_BY_SERIES = {"r01": "v1", "r02": "v1", "r03": "v1", "r04": "v2",
                  "r05": "v2", "r06": "v2", "r07": "v2", "r08": "v2"}
# Scales for the sensitivity of the joint score.  The first one is the scale of the
# first pass.  The other six were named by the cross-check AFTER the evaluation
# windows had been seen: they show how far the result moves, they are not a
# choice of a better scale.  Order: errors, p95 ms, CPU %, readiness s.
JOINT_SCALES = {
    "loose profile (20; 100; 100; 0.75), first pass": JOINT_SCALE,
    "strict profile (4; 25; 80; 0.1)": (4.0, 25.0, 80.0, 0.1),
    "r05 limits (20; 25; 100; 0.75)": (20.0, 25.0, 100.0, 0.75),
    "unit (1; 1; 1; 1)": (1.0, 1.0, 1.0, 1.0),
    "(1; 20; 10; 0.1)": (1.0, 20.0, 10.0, 0.1),
    "(1; 10; 100; 0.1)": (1.0, 10.0, 100.0, 0.1),
    "(5; 50; 50; 0.5)": (5.0, 50.0, 50.0, 0.5),
}
# Two-sided 0.95 Student quantiles for the group-based spread (degrees of freedom -> t).
T975 = {6: 2.446912, 10: 2.228139}


def envelope(columns, action, rule):
    """runner.py freeze_forecasts: columns is a list of four lists of calibration values."""
    m = [max(c) for c in columns]
    if rule == "v1":   # runner.py, r02/runner.py, r03/runner.py
        return [m[0] + 1, 1.25 * m[1] + 2, min(100, m[2] + 5),
                0 if action == "a0" else 1.25 * m[3] + .01]
    if rule == "v2":   # r04-r07/runner.py (r08 runs the r07 code)
        return [m[0] + 2, max(10, 1.5 * m[1] + 5), 100,
                0 if action == "a0" else max(.15, 1.5 * m[3] + .02)]
    raise ValueError(rule)


def fixed_margin(columns, margin, base):
    """(1 + margin) * mean, or (1 + margin) * last calibration value (time order)."""
    if base == "mean":
        return [(1 + margin) * sum(c) / len(c) for c in columns]
    if base == "last":
        return [(1 + margin) * c[-1] for c in columns]
    raise ValueError(base)


def conformal_rank(n, level):
    """Rank of the order statistic; None when n is too small for a finite bound."""
    k = math.ceil((n + 1) * level - 1e-12)
    return k if k <= n else None


def conformal_quantile(values, level):
    k = conformal_rank(len(values), level)
    return math.inf if k is None else sorted(values)[k - 1]


def conformal(columns, level):
    return [conformal_quantile(c, level) for c in columns]


def joint_score(x, scale=JOINT_SCALE):
    return max(v / s for v, s in zip(x, scale))


def conformal_joint(columns, level, scale=JOINT_SCALE):
    scores = [joint_score(x, scale) for x in zip(*columns)]
    q = conformal_quantile(scores, level)
    return [q * s for s in scale]


def min_calibration(level):
    """Smallest calibration size with a finite split conformal bound."""
    n = 1
    while conformal_rank(n, level) is None:
        n += 1
    return n


# ---------------------------------------------------------------- exact binomial limits

def _log_pmf(k, n, p):
    if p <= 0:
        return 0.0 if k == 0 else -math.inf
    if p >= 1:
        return 0.0 if k == n else -math.inf
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
            + k * math.log(p) + (n - k) * math.log1p(-p))


def binom_cdf(k, n, p):
    """P(X <= k) for X ~ Bin(n, p); the shorter tail is summed."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    if k + 1 <= n - k:
        return min(1.0, sum(math.exp(_log_pmf(i, n, p)) for i in range(k + 1)))
    return max(0.0, 1.0 - sum(math.exp(_log_pmf(i, n, p)) for i in range(k + 1, n + 1)))


def _solve(f, target):
    """f is decreasing in p on [0, 1]; return p with f(p) = target."""
    lo, hi = 0.0, 1.0
    for _ in range(60):
        mid = (lo + hi) / 2
        if f(mid) > target:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


@functools.lru_cache(maxsize=None)
def cp_lower(k, n, confidence=0.95):
    """One-sided Clopper-Pearson lower limit for a proportion with k successes of n."""
    if n == 0 or k == 0:
        return 0.0
    # P(X >= k | p) = 1 - confidence, that is P(X <= k-1 | p) = confidence
    return _solve(lambda p: binom_cdf(k - 1, n, p), confidence)


@functools.lru_cache(maxsize=None)
def cp_upper(k, n, confidence=0.95):
    if n == 0 or k == n:
        return 1.0
    return _solve(lambda p: binom_cdf(k, n, p), 1 - confidence)


def clopper_pearson(k, n, confidence=0.95):
    """Two-sided exact interval."""
    side = 1 - (1 - confidence) / 2
    return cp_lower(k, n, side), cp_upper(k, n, side)


def group_spread(groups):
    """Calculation model, not a measurement: ratio estimate over whole groups.

    groups: list of (covered, windows).  The pooled share is the same as for
    single windows; its standard error is taken between groups (windows inside
    a group are not assumed independent, groups are).  Returns the pooled share,
    both standard errors, their variance ratio and a Student interval with
    len(groups) - 1 degrees of freedom when the quantile is tabulated.
    """
    g = len(groups)
    k, n = sum(a for a, _ in groups), sum(b for _, b in groups)
    if g < 2 or n == 0:
        raise ValueError("at least two non-empty groups are needed")
    p = k / n
    var = g / (g - 1) * sum((a - p * b) ** 2 for a, b in groups) / n ** 2
    var_single = p * (1 - p) / n
    shares = [a / b for a, b in groups]
    t = T975.get(g - 1)
    return dict(groups=g, k=k, n=n, share=p, se_between_groups=math.sqrt(var),
                se_independent_windows=math.sqrt(var_single),
                variance_ratio=var / var_single if var_single else None,
                group_share_min=min(shares), group_share_max=max(shares),
                t_interval=[max(0.0, p - t * math.sqrt(var)), min(1.0, p + t * math.sqrt(var))] if t else None)


def min_windows(level, confidence=0.95):
    """Windows without a single exceedance needed to state coverage >= level."""
    n = 1
    while level ** n > 1 - confidence:
        n += 1
    return n
