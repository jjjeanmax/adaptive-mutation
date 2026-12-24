"""Calculation model only (no data): break-even numbers of units for the Student lower bound, and conformal
arithmetic.  Corrected 24.12.2026 after the check:
  * the Student quantile is exact (incomplete beta), not a step table (the table gave J = 20 instead of 19
    for sd 0.05, true mean 0.97, target 0.95);
  * "student_lower_bound_break_even" is the J at which the EXPECTED lower bound equals the target, i.e. about
    a 50 % chance to pass, not a sufficient size.  Sufficient sizes (pass >= 0.80) are in acceptance_power.json.

    python -I -X utf8 -B prog/units_needed.py --out units_needed.json
    (--from-git REPOSITORY is accepted for uniformity; this program reads no repository data)
"""
import argparse
import json
import math
import sys
from pathlib import Path


def _betacf(a, b, x):
    tiny, qab, qap, qam = 1e-300, a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    d = 1.0 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 400):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        d = 1.0 / (d if abs(d) > tiny else tiny)
        c = 1.0 + aa / c
        c = c if abs(c) > tiny else tiny
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        d = 1.0 / (d if abs(d) > tiny else tiny)
        c = 1.0 + aa / c
        c = c if abs(c) > tiny else tiny
        de = d * c
        h *= de
        if abs(de - 1.0) < 1e-15:
            break
    return h


def betainc(a, b, x):
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    lb = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log1p(-x)
    if x < (a + 1) / (a + b + 2):
        return math.exp(lb) * _betacf(a, b, x) / a
    return 1.0 - math.exp(lb) * _betacf(b, a, 1 - x) / b


def t95(df):
    lo, hi = 0.0, 1000.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if 1 - 0.5 * betainc(df / 2, 0.5, df / (df + mid * mid)) < 0.95:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def zero_fail(p, conf=0.95):
    # smallest J with p**J <= 1-conf: all J units pass -> pass rate >= p claimed
    return math.ceil(math.log(1 - conf) / math.log(p))


def j_student(sd, m, target):
    for J in range(2, 1000):
        if m - t95(J - 1) * sd / math.sqrt(J) >= target:
            return J
    return None


def ncal(q):
    n = 1
    while math.ceil((n + 1) * q - 1e-12) > n:
        n += 1
    return n


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--from-git", type=Path, metavar="REPOSITORY", help="accepted for uniformity; no data are read")
    a = ap.parse_args(argv)
    if a.from_git:
        print("units_needed.py reads no repository data; --from-git ignored")
    out = {"evidence_kind": "расчётная модель (не измерение)",
           "binary_units_all_pass": {str(p): zero_fail(p) for p in (0.80, 0.90, 0.95)},
           "student_lower_bound_break_even": {},
           "student_lower_bound_meaning": "J at which the expected one-sided 95 % lower bound equals the target: "
                                          "about 50 % pass probability, NOT a sufficient size (see acceptance_power.json)"}
    for target in (0.90, 0.95):
        for sd in (0.03, 0.05, 0.078):
            for m in (target + 0.01, target + 0.02, target + 0.03, target + 0.04):
                out["student_lower_bound_break_even"][f"target={target} sd={sd} true_mean={round(m, 2)}"] = j_student(sd, m, target)
    out["conformal_min_calibration"] = {str(q): ncal(q) for q in (0.90, 0.95, 0.975, 0.99)}
    # expected coverage of split conformal with n calibration windows at level q: ceil((n+1)q)/(n+1)
    out["conformal_expected_coverage"] = {f"q={q} n={n}": round(math.ceil((n + 1) * q - 1e-12) / (n + 1), 4)
                                          for q in (0.90, 0.95, 0.975) for n in (19, 39, 59, 79)}
    out["unit_floor_rule_allowed_exceedances"] = {str(n): math.floor(0.05 * n) for n in (12, 48, 60, 90)}
    a.out.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(out, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
