"""Calculation model ("расчётная модель"): operating characteristics of acceptance rules for the joint coverage
of article 4 (COVERAGE_SPEC4.md, part 1.4).  No data are read; standard library only; fixed random seed.

Model of one unit (one calibration run on its own environment start):
  * a split-conformal bound built at level q from n_cal exchangeable calibration windows has conditional
    coverage C ~ Beta(k, n_cal + 1 - k), k = ceil((n_cal + 1) q)  (q = 0.975, n_cal = 39 -> Beta(39, 1));
  * the unit has n_test change windows; misses M | C ~ Binomial(n_test, 1 - C), so M is beta-binomial;
  * units are independent.  Windows inside a unit are dependent through C, which this model contains.
Two requirements (task of 24.12.2026):
  (1) a correctly calibrated bound (q = 0.975, claim 0.95) passes with probability >= 0.80;
  (2) a bound with true coverage 0.90 under the claim 0.95 is rejected with probability >= 0.80.
"Bad" bounds: conformal at level 0.90 from the same n_cal (Beta(36, 4) for n_cal = 39), and coverage exactly
0.90 in every unit; the worse of the two is used.  Sensitivity: extra spread between units (coverage drawn
from a Beta with the same mean and a larger standard deviation), because the r01-r08 shares spread much more
than this model allows (sd 0.078 between 11 pairs, retrospective).

Rules:
  B0  the rule of the first draft: one-sided 95 % Student lower bound of the unweighted mean share >= 0.95 AND
      no unit below 0.90 (reproduced for reference);
  B1  the same lower bound >= 0.95, no per-unit floor (the minimum is reported, not used for the decision);
  B2  B1 plus a floor that a correct unit almost never breaks: no unit below 0.80;
  A1  per unit: pass if misses <= m; claim if at least k of J units pass (k, m, J chosen here: the smallest J,
      and for fixed J = 6, 12, 16 the admissible (m, k) that passes a bound with true coverage 0.95 least
      often).  A1 separates 0.975 from 0.90; it does not by itself say "coverage >= 0.95" (see its pass
      probability at 0.95).

    python -I -X utf8 -B acceptance_power.py --out acceptance_power.json
    (--from-git REPOSITORY is accepted for uniformity with the other programs; this program reads no
     repository data, and the output does not depend on it)
"""
import argparse
import json
import math
import random
import sys
from pathlib import Path

SEED = 20261224
REPS = 20000          # Monte Carlo repetitions for the Student rules (standard error <= 0.0036)
J_GRID = (4, 6, 8, 10, 12, 14, 16, 18, 20, 24, 29, 32, 40)
PASS_MIN = 0.80       # requirement (1)
BAD_PASS_MAX = 0.20   # requirement (2)


# ---- exact Student quantile ------------------------------------------------------------------------------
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


def t_quantile(p, df):
    lo, hi = 0.0, 1000.0
    for _ in range(200):
        mid = (lo + hi) / 2
        q = 0.5 * betainc(df / 2, 0.5, df / (df + mid * mid))
        if 1 - q < p:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


# ---- distributions -----------------------------------------------------------------------------------------
def conformal_beta(q, n_cal):
    k = math.ceil((n_cal + 1) * q - 1e-12)
    return k, n_cal + 1 - k


def beta_with(mean, sd):
    s = mean * (1 - mean) / sd ** 2 - 1
    return mean * s, (1 - mean) * s


def misses_pmf(n, cov):
    """pmf of misses among n windows; cov = ('beta', a, b) for coverage ~ Beta(a, b) or ('fixed', c)."""
    if cov[0] == "fixed":
        c = cov[1]
        return [math.comb(n, m) * (1 - c) ** m * c ** (n - m) for m in range(n + 1)]
    _, a, b = cov        # misses ~ BetaBinomial(n, alpha = b, beta = a)
    lB = lambda x, y: math.lgamma(x) + math.lgamma(y) - math.lgamma(x + y)
    return [math.exp(math.log(math.comb(n, m)) + lB(m + b, n - m + a) - lB(b, a)) for m in range(n + 1)]


def cov_label(cov):
    if cov[0] == "fixed":
        return f"coverage {cov[1]} in every unit"
    a, b = cov[1], cov[2]
    return f"Beta({round(a, 2)}, {round(b, 2)}), mean {round(a / (a + b), 4)}, sd {round(math.sqrt(a * b / ((a + b) ** 2 * (a + b + 1))), 4)}"


# ---- rules -------------------------------------------------------------------------------------------------
def student_rules(J, n, pmf, rng, reps=REPS):
    """Monte Carlo pass probabilities of B0, B1, B2 for J units of n change windows."""
    cum, s = [], 0.0
    for p in pmf:
        s += p
        cum.append(s)
    cum[-1] = max(cum[-1], 1.0)
    pop = list(range(n + 1))
    tq = t_quantile(0.95, J - 1)
    b0 = b1 = b2 = 0
    for _ in range(reps):
        sh = [1 - m / n for m in rng.choices(pop, cum_weights=cum, k=J)]
        mean = sum(sh) / J
        sd = math.sqrt(sum((x - mean) ** 2 for x in sh) / (J - 1))
        ok = mean - tq * sd / math.sqrt(J) >= 0.95
        lo = min(sh)
        b1 += ok
        b0 += ok and lo >= 0.90
        b2 += ok and lo >= 0.80
    return {"B0": b0 / reps, "B1": b1 / reps, "B2": b2 / reps}


def binom_tail(J, p, k):
    return sum(math.comb(J, i) * p ** i * (1 - p) ** (J - i) for i in range(k, J + 1))


def rule_a1_search(n, good_pmf, bad_pmfs, j_max=40):
    """Smallest J (then smallest k) meeting both requirements; per-unit threshold m searched."""
    best = None
    for m in range(0, n // 4):
        p1 = sum(good_pmf[: m + 1])
        p0 = max(sum(b[: m + 1]) for b in bad_pmfs)
        for J in range(1, j_max + 1):
            hit = None
            for k in range(1, J + 1):
                if binom_tail(J, p1, k) >= PASS_MIN and binom_tail(J, p0, k) <= BAD_PASS_MAX:
                    hit = k
                    break
            if hit:
                cand = (J, m, hit, p1, p0)
                if best is None or cand[0] < best[0]:
                    best = cand
                break
    if best is None:
        return None
    J, m, k, p1, p0 = best
    return dict(J=J, unit_passes_if_misses_at_most=m, units_that_must_pass=k,
                unit_pass_probability_correct=round(p1, 4), unit_pass_probability_bad_worst=round(p0, 4),
                pass_probability_correct=round(binom_tail(J, p1, k), 4),
                pass_probability_bad_worst=round(binom_tail(J, p0, k), 4))


def rule_a1_at_J(n, J, good_pmf, bad_pmfs, pmf95):
    """For a fixed number of units: among (m, k) meeting both requirements, the one that passes a bound with
    true coverage 0.95 least often (the strictest admissible choice)."""
    best = None
    for m in range(0, n // 4):
        p1 = sum(good_pmf[: m + 1])
        p0 = max(sum(b[: m + 1]) for b in bad_pmfs)
        p95 = sum(pmf95[: m + 1])
        for k in range(1, J + 1):
            g, b = binom_tail(J, p1, k), binom_tail(J, p0, k)
            if g >= PASS_MIN and b <= BAD_PASS_MAX:
                cand = (binom_tail(J, p95, k), m, k, g, b, p1)
                if best is None or cand[0] < best[0]:
                    best = cand
    if best is None:
        return None
    p95, m, k, g, b, p1 = best
    return dict(J=J, unit_passes_if_misses_at_most=m, units_that_must_pass=k,
                unit_pass_probability_correct=round(p1, 4), pass_probability_correct=round(g, 4),
                pass_probability_bad_worst=round(b, 4), pass_probability_true_0_95=round(p95, 4))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--from-git", type=Path, metavar="REPOSITORY",
                    help="accepted for uniformity; no repository data are read")
    a = ap.parse_args(argv)
    if a.from_git:
        print("acceptance_power.py reads no repository data; --from-git ignored")
    rng = random.Random(SEED)
    out = dict(evidence_kind="расчётная модель (не измерение)", seed=SEED, reps_student_rules=REPS,
               requirements=dict(pass_correct_at_least=PASS_MIN, pass_bad_at_most=BAD_PASS_MAX))

    # rule A of the first draft, exact: one unit, misses <= floor(0.05 n)
    out["rule_A_first_draft_unit_pass_probability_exact"] = {
        f"n_test={n} misses<={math.floor(0.05 * n)} n_cal=39": round(sum(misses_pmf(n, ("beta", 39, 1))[: math.floor(0.05 * n) + 1]), 4)
        for n in (48, 60)}

    configs = {}
    for n_cal in (39, 79):
        for n in (48, 96):
            ka, kb = conformal_beta(0.975, n_cal)
            ba, bb = conformal_beta(0.90, n_cal)
            models = {
                "correct_conformal_0.975": ("beta", ka, kb),
                "true_0.95_conformal": ("beta",) + conformal_beta(0.95, n_cal),
                "true_0.925_conformal": ("beta",) + conformal_beta(0.925, n_cal),
                "bad_conformal_0.90": ("beta", ba, bb),
                "bad_fixed_0.90": ("fixed", 0.90),
            }
            if n_cal == 39:
                models["correct_mean_0.975_sd_0.03"] = ("beta",) + beta_with(0.975, 0.03)
                models["correct_mean_0.975_sd_0.05"] = ("beta",) + beta_with(0.975, 0.05)
                models["bad_mean_0.90_sd_0.05"] = ("beta",) + beta_with(0.90, 0.05)
            pmfs = {k: misses_pmf(n, v) for k, v in models.items()}
            student = {}
            for J in J_GRID:
                student[str(J)] = {k: {r: round(p, 4) for r, p in student_rules(J, n, pmfs[k], rng).items()}
                                   for k in models}

            def first_j(rule, model):
                for J in J_GRID:
                    if student[str(J)][model][rule] >= PASS_MIN:
                        return J
                return None
            need = {}
            for rule in ("B0", "B1", "B2"):
                for model in [m for m in models if m.startswith("correct")]:
                    J = first_j(rule, model)
                    need[f"{rule}|{model}"] = None if J is None else dict(
                        J=J, pass_correct=student[str(J)][model][rule],
                        pass_bad_conformal_0_90=student[str(J)]["bad_conformal_0.90"][rule],
                        pass_bad_fixed_0_90=student[str(J)]["bad_fixed_0.90"][rule],
                        pass_true_0_95=student[str(J)]["true_0.95_conformal"][rule],
                        pass_true_0_925=student[str(J)]["true_0.925_conformal"][rule])
            a1 = {"pure_conformal": rule_a1_search(n, pmfs["correct_conformal_0.975"],
                                                   [pmfs["bad_conformal_0.90"], pmfs["bad_fixed_0.90"]])}
            if a1["pure_conformal"]:
                d = a1["pure_conformal"]
                p95 = sum(pmfs["true_0.95_conformal"][: d["unit_passes_if_misses_at_most"] + 1])
                d["pass_probability_true_0_95"] = round(binom_tail(d["J"], p95, d["units_that_must_pass"]), 4)
            for J in (6, 12, 16):
                d = rule_a1_at_J(n, J, pmfs["correct_conformal_0.975"],
                                 [pmfs["bad_conformal_0.90"], pmfs["bad_fixed_0.90"]], pmfs["true_0.95_conformal"])
                if d:   # the same (m, k) under the spread sensitivity models
                    for mdl in [x for x in models if "_sd_" in x]:
                        p = sum(pmfs[mdl][: d["unit_passes_if_misses_at_most"] + 1])
                        d[f"pass_probability_{mdl}"] = round(binom_tail(J, p, d["units_that_must_pass"]), 4)
                a1[f"fixed_J={J}_strictest"] = d
            if n_cal == 39:
                a1["spread_sd_0.03_vs_bad_sd_0.05"] = rule_a1_search(
                    n, pmfs["correct_mean_0.975_sd_0.03"],
                    [pmfs["bad_conformal_0.90"], pmfs["bad_fixed_0.90"], pmfs["bad_mean_0.90_sd_0.05"]])
                a1["spread_sd_0.05_vs_bad_sd_0.05"] = rule_a1_search(
                    n, pmfs["correct_mean_0.975_sd_0.05"],
                    [pmfs["bad_conformal_0.90"], pmfs["bad_fixed_0.90"], pmfs["bad_mean_0.90_sd_0.05"]])
            configs[f"n_cal={n_cal} n_test={n}"] = dict(
                models={k: cov_label(v) for k, v in models.items()},
                student_rules_pass_probability_by_J=student,
                smallest_J_on_grid_with_pass_correct_at_least_0_80=need,
                rule_A1=a1)
    out["configs"] = configs
    out["J_grid"] = list(J_GRID)
    a.out.write_text(json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    for c, v in configs.items():
        print(c)
        for k, x in v["smallest_J_on_grid_with_pass_correct_at_least_0_80"].items():
            print("  ", k, x)
        for k, x in v["rule_A1"].items():
            print("   A1", k, x)
    return 0


if __name__ == "__main__":
    sys.exit(main())
