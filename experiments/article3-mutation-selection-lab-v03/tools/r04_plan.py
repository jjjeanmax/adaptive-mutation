"""Series-size plan for the r04 main series from the actual discordant pairs of a pilot ``summary.json``.

Unit: a family (one condition, one block/seed, all policies). Contrast: paired relevance of PI_phase against a
competitor inside a family, counted only where both policies have a defined relevance (the same rule as
``paired`` in run_r04_pilot.summarize; families with an a0 decision or an unverifiable outcome drop out of that
contrast). Primary test: exact two-sided sign test on the discordant pairs.

Two quantities come from the pilot and are recounted here from ``rows`` so that the text of R04_DESIGN can be
checked against the data: the share of discordant pairs p_d among pairs with defined relevance (exact
Clopper-Pearson interval) and the list of discordant families. One quantity is an assumption and is printed as
such: the split pi = P(PI_phase relevant | discordant) under the alternative. The pilot's observed split (every
discordant pair in favour of PI_phase) is deliberately not the planning value: a plan built on it would need
almost nothing and would rest on the pilot's own noise.

For each contrast and each assumed pi the tool prints the smallest number m of discordant pairs at which the
exact test with two-sided level alpha (Bonferroni over the contrasts) reaches power >= 1 - beta, and the number of
families N = ceil(m / p_d) from the point estimate and from the lower confidence bound of p_d (conservative).
Nothing here is a measured result of the main series; it is the registered way to derive its size.
"""
from __future__ import annotations

import argparse
import json
import math
from collections import Counter
from pathlib import Path

PRIMARY_CONTRASTS = ("paired_relevance_PI_phase_minus_Prule", "paired_relevance_PI_phase_minus_Pstate",
                     "paired_relevance_PI_phase_minus_PI_obs")
CELLS = ("(1,0)", "(0,1)", "(1,1)", "(0,0)")


def binom_pmf(k, n, p):
    return math.comb(n, k) * p ** k * (1.0 - p) ** (n - k)


def binom_cdf(k, n, p):
    """P(X <= k) for X ~ Bin(n, p); exact boundaries: 1 at k >= n, 0 at k < 0 (no 0 ** negative at p = 1)."""
    if k >= n:
        return 1.0
    if k < 0:
        return 0.0
    return sum(binom_pmf(i, n, p) for i in range(0, k + 1))


def clopper_pearson(k, n, conf=0.95):
    """Exact two-sided interval for a binomial proportion by bisection on the binomial CDF."""
    if n == 0:
        return (None, None)
    alpha = 1.0 - conf

    def solve(target, lo, hi, f):
        for _ in range(200):
            mid = 0.5 * (lo + hi)
            if f(mid) > target:
                hi = mid
            else:
                lo = mid
        return 0.5 * (lo + hi)

    lower = 0.0 if k == 0 else solve(alpha / 2, 0.0, 1.0, lambda p: 1.0 - binom_cdf(k - 1, n, p))
    upper = 1.0 if k == n else solve(1.0 - alpha / 2, 0.0, 1.0, lambda p: 1.0 - binom_cdf(k, n, p))
    # f is increasing in p; the upper bound solves P(X <= k | p) = alpha/2 through the upper tail
    return (lower, upper)


def sign_test_power(m, pi, alpha):
    """Power of the exact two-sided sign test on m discordant pairs when P(pair favours PI_phase) = pi."""
    c_hi = next((c for c in range(0, m + 1) if 1.0 - binom_cdf(c - 1, m, 0.5) <= alpha / 2), None)
    if c_hi is None:
        return 0.0
    c_lo = m - c_hi
    return (1.0 - binom_cdf(c_hi - 1, m, pi)) + binom_cdf(c_lo, m, pi)


def power_table(m, pi, alpha, upto):
    """Power of the exact sign test for every discordant count from m to upto (it is not monotone in the count)."""
    return {k: sign_test_power(k, pi, alpha) for k in range(m, upto + 1)}


def block_safe_threshold(m, pi, alpha, power, overshoot, limit=5000):
    """Smallest threshold t >= m such that every count in [t, t + overshoot] reaches the power.

    Collection stops only after a completed block, so the final discordant count may exceed the threshold by up to
    ``overshoot`` pairs (cases per block minus one); the power of the exact discrete test is not monotone in the
    count, so the plan threshold must cover the whole crossing range, not only its lower end."""
    for t in range(m, limit):
        if all(sign_test_power(k, pi, alpha) >= power for k in range(t, t + overshoot + 1)):
            return t
    return None


def min_discordant(pi, alpha, power, limit=5000):
    """Smallest m with sign_test_power(m, pi, alpha) >= power; None if not reached below ``limit``."""
    for m in range(1, limit + 1):
        if sign_test_power(m, pi, alpha) >= power:
            return m
    return None


def recount(rows, a, b):
    """Recount the paired cells of ``paired`` in run_r04_pilot and list the discordant families."""
    families = {}
    for x in rows:
        families.setdefault((x["case"], x["block"]), {})[x["policy"]] = x
    cells, discordant = Counter(), []
    for (case, block), fam in sorted(families.items()):
        if a in fam and b in fam and fam[a]["relevant"] is not None and fam[b]["relevant"] is not None:
            cell = (int(fam[a]["relevant"]), int(fam[b]["relevant"]))
            cells[cell] += 1
            if cell[0] != cell[1]:
                discordant.append({"case": case, "block": block, "cell": "(%d,%d)" % cell})
    return ({"(1,0)": cells[(1, 0)], "(0,1)": cells[(0, 1)], "(1,1)": cells[(1, 1)], "(0,0)": cells[(0, 0)],
             "difference": cells[(1, 0)] - cells[(0, 1)]}, discordant)


def contrast_policies(key):
    a, b = key.replace("paired_relevance_", "").split("_minus_")
    return a, b


def plan(summary, contrasts, alpha, power, pis, conf=0.95, policies=9):
    rows = summary["rows"]
    k = len(contrasts)
    per_test_alpha = alpha / k
    cases = len({x["case"] for x in rows})
    pilot_blocks = len({x["block"] for x in rows})
    overshoot = max(cases - 1, 0)
    out = {"scope": summary.get("scope"), "episodes": summary.get("episodes"), "alpha_family": alpha,
           "alpha_per_contrast": per_test_alpha, "power": power, "assumed_splits": list(pis), "contrasts": {},
           "cases": cases, "pilot_blocks": pilot_blocks, "overshoot": overshoot, "policies_in_series": policies,
           "episodes_per_block": cases * policies}
    for key in contrasts:
        a, b = contrast_policies(key)
        cells, discordant = recount(rows, a, b)
        stored = summary.get(key)
        consistent = stored is None or all(stored.get(c) == cells[c] for c in CELLS)
        pairs = sum(cells[c] for c in CELLS)
        d = cells["(1,0)"] + cells["(0,1)"]
        p_d = d / pairs if pairs else None
        lo, hi = clopper_pearson(d, pairs, conf) if pairs else (None, None)
        pairs_per_block = pairs / pilot_blocks if pilot_blocks else None  # verifiable families per block in the pilot
        sizes = {}
        for pi in pis:
            m = min_discordant(pi, per_test_alpha, power)
            t = block_safe_threshold(m, pi, per_test_alpha, power, overshoot) if m is not None else None

            def need(count, rate):
                return math.ceil(count / rate) if count is not None and rate else None

            def blocks(n_pairs):
                return math.ceil(n_pairs / pairs_per_block) if n_pairs is not None and pairs_per_block else None

            pairs_point, pairs_low = need(t, p_d), need(t, lo)
            sizes[str(pi)] = {"m_discordant": m, "threshold": t,
                              "power_by_count": ({str(c): round(v, 4) for c, v in power_table(m, pi, per_test_alpha, (t or m) + overshoot).items()}
                                                 if m is not None else {}),
                              "pairs_point": pairs_point, "blocks_point": blocks(pairs_point),
                              "episodes_point": (blocks(pairs_point) * cases * policies if blocks(pairs_point) is not None else None),
                              "pairs_lower_bound": pairs_low, "blocks_lower_bound": blocks(pairs_low)}
        out["contrasts"][key] = {"policies": [a, b], "cells": cells, "stored_cells_consistent": consistent,
                                 "pairs_defined": pairs, "discordant": d, "p_discordant": p_d,
                                 "p_discordant_interval": [lo, hi], "pairs_per_block": pairs_per_block,
                                 "discordant_families": discordant, "sizes": sizes}
    return out


def sensitivity(pis, p_ds, alpha, power, overshoot, pairs_per_block, cases, policies):
    """Series size over a grid of the two planning inputs: the assumed split pi and the discordant-pair rate p_d."""
    rows = []
    for pi in pis:
        m = min_discordant(pi, alpha, power)
        t = block_safe_threshold(m, pi, alpha, power, overshoot) if m is not None else None
        for pd in p_ds:
            pairs = math.ceil(t / pd) if t is not None and pd else None
            blocks = math.ceil(pairs / pairs_per_block) if pairs is not None and pairs_per_block else None
            rows.append({"pi": pi, "p_d": pd, "m": m, "threshold": t, "pairs": pairs, "blocks": blocks,
                         "episodes": blocks * cases * policies if blocks is not None else None})
    return rows


def registered_plan_sensitivity(threshold, max_blocks, pairs_per_block, pis, p_ds, alpha, overshoot):
    """The registered plan held fixed (threshold and block cap): its power over the crossing range for each assumed
    split pi, and for each discordant rate p_d the expected number of blocks to reach the threshold and the probability
    of reaching it within the cap, the verifiable pairs of the cap being modelled as Bin(cap * pairs_per_block, p_d)."""
    power_rows = []
    for pi in pis:
        span = [sign_test_power(k, pi, alpha) for k in range(threshold, threshold + overshoot + 1)]
        power_rows.append({"pi": pi, "power_min": min(span), "power_max": max(span)})
    n = int(round(max_blocks * pairs_per_block)) if pairs_per_block else 0
    reach_rows = []
    for pd in p_ds:
        expected_blocks = math.ceil(threshold / (pd * pairs_per_block)) if pd and pairs_per_block else None
        reach = (1.0 - binom_cdf(threshold - 1, n, pd)) if n else None
        reach_rows.append({"p_d": pd, "expected_blocks": expected_blocks,
                           "within_cap": expected_blocks is not None and expected_blocks <= max_blocks,
                           "p_reach_within_cap": reach})
    return {"threshold": threshold, "max_blocks": max_blocks, "pairs_in_cap": n, "power_by_pi": power_rows, "reach_by_rate": reach_rows}


def render_registered(reg):
    lines = [f"### Зарегистрированный план (порог {reg['threshold']}, предел {reg['max_blocks']} блоков, до {reg['pairs_in_cap']} проверяемых пар): "
             "мощность по π и достижимость порога по частоте", "", "| π (допущение) | Мощность при порог…порог+перелёт |", "|---|---|"]
    for r in reg["power_by_pi"]:
        lines.append(f"| {r['pi']} | {r['power_min']:.3f}–{r['power_max']:.3f} |")
    lines += ["", "| p_d (частота несогласованных пар) | Ориентир числа блоков до порога ⌈t / (p_d · пар на блок)⌉ | Ориентир объёма укладывается в предел | P(порог достигнут в пределе) |",
              "|---|---|---|---|"]
    for r in reg["reach_by_rate"]:
        pr = r["p_reach_within_cap"]
        pr_text = "—" if pr is None else ("< 0,001" if pr < 0.001 else f"{pr:.3f}")
        lines.append(f"| {r['p_d']} | {fmt(r['expected_blocks'])} | {'да' if r['within_cap'] else 'нет'} | {pr_text} |")
    lines.append("")
    return "\n".join(lines)


def render_sensitivity(rows, alpha, power):
    lines = [f"### Требуемый объём альтернативных планов: порог выбирается заново для каждого π (α на контраст {alpha:.4f}, мощность {power})", "",
             "| π | m | порог t | p_d | N пар | Блоков | Эпизодов |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['pi']} | {fmt(r['m'])} | {fmt(r['threshold'])} | {r['p_d']} | {fmt(r['pairs'])} | {fmt(r['blocks'])} | {fmt(r['episodes'])} |")
    lines.append("")
    return "\n".join(lines)


def fmt(x, nd=3):
    return "—" if x is None else (str(x) if isinstance(x, int) else f"{x:.{nd}f}")


def render(result, path):
    lines = [f"## План размера серии из `{path}`", "",
             f"Протокол пилота: {result['scope']}, эпизодов {result['episodes']}. Семейный уровень α = {result['alpha_family']}, "
             f"на контраст α/k = {result['alpha_per_contrast']:.4f} ({len(result['contrasts'])} контраста), мощность {result['power']}. "
             f"Доля π — допущение, не измерение.", "",
             "| Контраст | Пар с определённой релевантностью | (1,0) | (0,1) | Несогласованных | p_d | 95 % ТИ p_d | Несогласованные семьи | Сверка с summary |",
             "|---|---|---|---|---|---|---|---|---|"]
    for key, c in result["contrasts"].items():
        fams = "; ".join(f"{f['case'].split('_')[0]} b{f['block']} {f['cell']}" for f in c["discordant_families"]) or "—"
        lo, hi = c["p_discordant_interval"]
        lines.append(f"| {key.replace('paired_relevance_', '')} | {c['pairs_defined']} | {c['cells']['(1,0)']} | {c['cells']['(0,1)']} | "
                     f"{c['discordant']} | {fmt(c['p_discordant'])} | [{fmt(lo)}; {fmt(hi)}] | {fams} | "
                     f"{'совпадает' if c['stored_cells_consistent'] else 'РАСХОЖДЕНИЕ'} |")
    lines += ["", f"Порог останова покрывает перелёт до {result['overshoot']} пар (остановка после целого блока из {result['cases']} условий); "
              f"пар с определённой релевантностью на блок — по пилоту; эпизодов на блок {result['episodes_per_block']} "
              f"({result['cases']} условий × {result['policies_in_series']} политик).", "",
              "| Контраст | π (допущение) | m | Порог t | Мощность при t…t+перелёт | N пар по точечной p_d | Блоков | Эпизодов | N пар по нижней границе p_d | Блоков |",
              "|---|---|---|---|---|---|---|---|---|---|"]
    for key, c in result["contrasts"].items():
        for pi, s in c["sizes"].items():
            span = [v for k_, v in s["power_by_count"].items() if s["threshold"] is not None and int(k_) >= s["threshold"]]
            pw = f"{min(span):.3f}–{max(span):.3f}" if span else "—"
            lines.append(f"| {key.replace('paired_relevance_', '')} | {pi} | {fmt(s['m_discordant'])} | {fmt(s['threshold'])} | {pw} | "
                         f"{fmt(s['pairs_point'])} | {fmt(s['blocks_point'])} | {fmt(s['episodes_point'])} | "
                         f"{fmt(s['pairs_lower_bound'])} | {fmt(s['blocks_lower_bound'])} |")
    lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("summaries", nargs="+", help="summary.json of registered or pilot runs")
    ap.add_argument("--alpha", type=float, default=0.05, help="family-wise two-sided level (Bonferroni over contrasts)")
    ap.add_argument("--power", type=float, default=0.8)
    ap.add_argument("--pi", type=float, nargs="+", default=[0.75, 0.9], help="assumed P(discordant pair favours PI_phase)")
    ap.add_argument("--contrasts", nargs="+", default=list(PRIMARY_CONTRASTS))
    ap.add_argument("--policies", type=int, default=9, help="policies per family in the planned series (episodes per block)")
    ap.add_argument("--sensitivity", action="store_true", help="also print the size over a grid of pi and p_d")
    ap.add_argument("--registered-threshold", dest="registered_threshold", type=int, default=43, help="threshold of the registered plan")
    ap.add_argument("--registered-max-blocks", dest="registered_max_blocks", type=int, default=40, help="block cap of the registered plan")
    ap.add_argument("--p-discordant", dest="p_discordant", type=float, nargs="+", default=[0.067, 0.2, 0.3, 0.4],
                    help="discordant-pair rates for the sensitivity grid (pairs per block come from the summary)")
    ap.add_argument("--json", help="write the machine-readable plan here")
    args = ap.parse_args()
    results = {}
    for s in args.summaries:
        summary = json.loads(Path(s).read_text(encoding="utf-8"))
        results[s] = plan(summary, args.contrasts, args.alpha, args.power, args.pi, policies=args.policies)
        print(render(results[s], s))
        if args.sensitivity:
            res = results[s]
            primary = res["contrasts"][args.contrasts[0]]
            rows = sensitivity(args.pi, args.p_discordant, res["alpha_per_contrast"], args.power, res["overshoot"],
                               primary["pairs_per_block"], res["cases"], args.policies)
            res["sensitivity"] = rows
            print(render_sensitivity(rows, res["alpha_per_contrast"], args.power))
            reg = registered_plan_sensitivity(args.registered_threshold, args.registered_max_blocks, primary["pairs_per_block"],
                                              args.pi, args.p_discordant, res["alpha_per_contrast"], res["overshoot"])
            res["registered_plan"] = reg
            print(render_registered(reg))
    if args.json:
        Path(args.json).write_bytes(json.dumps(results, ensure_ascii=False, indent=1).encode("utf-8"))
    bad = [s for s, r in results.items() for c in r["contrasts"].values() if not c["stored_cells_consistent"]]
    return 2 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
