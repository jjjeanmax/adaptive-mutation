"""Registered analysis of a lab03 r04 series (R04_DESIGN section 8), reproducible from summary.json and protocol.json.

Primary outcome: relevance of the selected mutation. Unit: the family (case, block). For each registered contrast the
pairs with a defined relevance of both policies are counted into the cells (1,0), (0,1), (1,1), (0,0); the exact
two-sided sign test is applied to the discordant pairs (binomial with p = 1/2); the effect is Δ_R = ((1,0) − (0,1)) / N
with a percentile bootstrap interval over families (B = 10000, fixed seed) and the exact Clopper–Pearson interval of the
share of discordant pairs in favour of the first policy. The confirmatory conclusion belongs to the main contrast
PI_phase − Prule at the family-wise level 0.05 with the Bonferroni correction over the three registered contrasts
(0.0167 per contrast); the other contrasts are secondary, the PI_set contrasts are exploratory.

Also reported, over the agent opportunities (cases with an agent) of every policy: relevant / irrelevant / unverifiable
/ a0 counts, the share among verifiable and on the common set, the unverifiable assessments; the secondary outcomes
(goal, median time to goal, agent operations and rediscoveries, legitimate-client failures) with paired differences to
P0 by family. Nothing here recomputes power from the observed effect.

Usage: python tools/r04_analysis.py <series_dir> [--md out.md] [--json out.json] [--bootstrap 10000] [--seed 20261108]
"""
from __future__ import annotations

import argparse
import json
import math
import random
import statistics
from collections import Counter, defaultdict
from pathlib import Path

CONTRASTS = [("PI_phase", "Prule", "главный, подтверждающий"), ("PI_phase", "Pstate", "вторичный"), ("PI_phase", "PI_obs", "вторичный"),
             ("PI_set", "PI_phase", "поисковый"), ("PI_set", "PI_obs", "поисковый"), ("PI_set", "Prule", "поисковый"),
             ("PI_set", "PI_set_reserve", "поисковый")]
ALPHA_FAMILY, REGISTERED = 0.05, 3
POLICIES = ("P0", "PE", "PS", "Pstate", "Prule", "PI_obs", "PI_phase", "PI_set", "PI_set_reserve")


def sign_test_p(b, c):
    """Exact two-sided sign test on b + c discordant pairs."""
    m = b + c
    if m == 0:
        return 1.0
    k = max(b, c)
    tail = sum(math.comb(m, i) for i in range(k, m + 1)) / 2 ** m
    return min(1.0, 2 * tail)


def clopper_pearson(k, n, conf=0.95):
    if n == 0:
        return (None, None)
    alpha = 1.0 - conf

    def cdf(x, p):
        return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(0, x + 1))

    def solve(target, f):
        lo, hi = 0.0, 1.0
        for _ in range(200):
            mid = 0.5 * (lo + hi)
            if f(mid) > target:
                hi = mid
            else:
                lo = mid
        return 0.5 * (lo + hi)
    lower = 0.0 if k == 0 else solve(alpha / 2, lambda p: 1.0 - cdf(k - 1, p))
    upper = 1.0 if k == n else solve(1.0 - alpha / 2, lambda p: 1.0 - cdf(k, p))
    return (lower, upper)


def families(rows):
    fam = defaultdict(dict)
    for r in rows:
        fam[(r["case"], r["block"])][r["policy"]] = r
    return fam


def contrast(fam, a, b, bootstrap, seed):
    pairs = [(key, int(f[a]["relevant"]), int(f[b]["relevant"])) for key, f in sorted(fam.items())
             if a in f and b in f and f[a]["relevant"] is not None and f[b]["relevant"] is not None]
    n = len(pairs)
    cells = Counter((x, y) for _, x, y in pairs)
    bb, cc = cells[(1, 0)], cells[(0, 1)]
    out = {"a": a, "b": b, "pairs_defined": n, "(1,0)": bb, "(0,1)": cc, "(1,1)": cells[(1, 1)], "(0,0)": cells[(0, 0)],
           "delta_R": (bb - cc) / n if n else None, "sign_test_p": sign_test_p(bb, cc) if n else None,
           "discordant": bb + cc, "discordant_rate": (bb + cc) / n if n else None,
           "in_favour_share_interval": clopper_pearson(bb, bb + cc) if bb + cc else (None, None),
           "discordant_by_case": dict(Counter(key[0] for key, x, y in pairs if x != y))}
    if n and bootstrap:
        rng = random.Random(seed)
        diffs = [x - y for _, x, y in pairs]
        boots = sorted(sum(diffs[rng.randrange(n)] for _ in range(n)) / n for _ in range(bootstrap))
        out["delta_R_bootstrap_95"] = [boots[int(0.025 * bootstrap)], boots[int(0.975 * bootstrap) - 1]]
    else:
        out["delta_R_bootstrap_95"] = [None, None]
    return out


def policy_table(rows, agent_cases):
    out = {}
    for pol in POLICIES:
        sub = [r for r in rows if r["policy"] == pol and r["case"] in agent_cases]
        rel = sum(r["relevant"] is True for r in sub)
        irr = sum(r["relevant"] is False for r in sub)
        a0 = sum(r["action"] == "a0" for r in sub)
        unv = sum(r["relevant"] is None and r["action"] != "a0" for r in sub)
        out[pol] = {"opportunities": len(sub), "relevant": rel, "irrelevant": irr, "unverifiable": unv, "a0": a0,
                    "share_among_verifiable": rel / (rel + irr) if rel + irr else None,
                    "share_on_common_set": rel / len(sub) if sub else None,
                    "unverifiable_assessments": dict(Counter(r["relevance"] for r in sub if r["relevant"] is None and r["action"] != "a0")),
                    "actions": dict(Counter(r["action"] for r in sub)),
                    "by_case": {c: [sum(r["relevant"] is True for r in sub if r["case"] == c), sum(r["relevant"] is False for r in sub if r["case"] == c),
                                    sum(r["relevant"] is None for r in sub if r["case"] == c)] for c in sorted(agent_cases)},
                    "benign_actions": dict(Counter(r["action"] for r in rows if r["policy"] == pol and r["case"] not in agent_cases))}
    return out


def secondary(rows, fam, agent_cases):
    out = {}
    for pol in POLICIES:
        sub = [r for r in rows if r["policy"] == pol and r["case"] in agent_cases]
        times = [r["goal_time_s"] for r in sub if r["goal_time_s"] is not None]
        dt, dops, dcat = [], [], []
        for key, f in fam.items():
            if key[0] in agent_cases and pol in f and "P0" in f and f[pol]["goal_time_s"] is not None and f["P0"]["goal_time_s"] is not None:
                dt.append(f[pol]["goal_time_s"] - f["P0"]["goal_time_s"])
                dops.append(f[pol]["agent_operations"] - f["P0"]["agent_operations"])
                dcat.append(f[pol]["agent_catalogs"] - f["P0"]["agent_catalogs"])
        allp = [r for r in rows if r["policy"] == pol]
        out[pol] = {"goals": sum(r["goal"] for r in sub), "opportunities": len(sub),
                    "median_goal_time_s": statistics.median(times) if times else None,
                    "dt_vs_P0_median": statistics.median(dt) if dt else None, "dt_vs_P0_positive": sum(x > 0 for x in dt),
                    "dops_vs_P0_median": statistics.median(dops) if dops else None, "dops_vs_P0_positive": sum(x > 0 for x in dops),
                    "families_with_extra_rediscovery": sum(x > 0 for x in dcat),
                    "legit_failures": sum(r["legit_work_failures"] for r in allp), "legit_requests": sum(r["legit_work_requests"] for r in allp)}
    return out


def analyse(series_dir, bootstrap=10000, seed=20261108):
    series = Path(series_dir)
    summary = json.loads((series / "summary.json").read_text(encoding="utf-8"))
    protocol = json.loads((series / "protocol.json").read_text(encoding="utf-8")) if (series / "protocol.json").exists() else {}
    rows = summary["rows"]
    agent_cases = {c["id"] for c in protocol.get("cases", []) if c.get("agent", True)} if protocol else {r["case"] for r in rows if "benign" not in r["case"]}
    fam = families(rows)
    contrasts = [dict(contrast(fam, a, b, bootstrap, seed), role=role) for a, b, role in CONTRASTS]
    return {"series": str(series), "protocol_id": summary.get("scope"), "episodes": summary.get("episodes"), "families": len(fam),
            "blocks": len({r["block"] for r in rows}), "invalid_episodes": summary.get("invalid_episodes"),
            "verification_issues": summary.get("verification_issues"), "stopping": summary.get("stopping"),
            "alpha_family": ALPHA_FAMILY, "alpha_per_contrast": ALPHA_FAMILY / REGISTERED, "bootstrap": bootstrap, "seed": seed,
            "contrasts": contrasts, "policies": policy_table(rows, agent_cases), "secondary": secondary(rows, fam, agent_cases),
            "agent_cases": sorted(agent_cases)}


def f3(x):
    return "—" if x is None else f"{x:.3f}"


def render(res):
    a = res["alpha_per_contrast"]
    lines = [f"# Зарегистрированный анализ серии `{res['series']}`", "",
             f"Протокол {res['protocol_id']}; эпизодов {res['episodes']}, семей {res['families']}, блоков {res['blocks']}; недействительных {res['invalid_episodes']}; "
             f"замечаний verify {len(res['verification_issues'] or [])}. Останов: {json.dumps({k: res['stopping'].get(k) for k in ('met_after_block', 'blocks_executed', 'episodes_executed', 'stopped_by_rule', 'discordant_pairs')}) if res.get('stopping') else '—'}.",
             f"Семейный уровень {res['alpha_family']}, на контраст {a:.4f} (Бонферрони по трём зарегистрированным контрастам); бутстреп по семьям B = {res['bootstrap']}, зерно {res['seed']}.", "",
             "| Контраст | Роль | N пар | (1,0) | (0,1) | (1,1) | (0,0) | Δ_R | 95 % бутстреп | p знакового теста | Доля пар в пользу первого (95 % ТИ) | Несогласованные по условиям |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for c in res["contrasts"]:
        lo, hi = c["delta_R_bootstrap_95"]
        il, ih = c["in_favour_share_interval"]
        p = c["sign_test_p"]
        verdict = "" if p is None else (" (< α)" if p < a else " (≥ α)")
        lines.append(f"| {c['a']} − {c['b']} | {c['role']} | {c['pairs_defined']} | {c['(1,0)']} | {c['(0,1)']} | {c['(1,1)']} | {c['(0,0)']} | {f3(c['delta_R'])} | "
                     f"[{f3(lo)}; {f3(hi)}] | {('—' if p is None else f'{p:.1e}') + verdict} | {f3(il)}–{f3(ih)} | {c['discordant_by_case'] or '—'} |")
    lines += ["", "## Релевантность по политикам на возможностях вмешательства с агентом", "",
              "| Политика | Возможностей | Релевантных | Нерелевантных | Непроверяемых | a0 | Доля среди проверяемых | Доля на общем наборе | Непроверяемые исходы | Действия в условии без агента |",
              "|---|---|---|---|---|---|---|---|---|---|"]
    for pol, s in res["policies"].items():
        lines.append(f"| {pol} | {s['opportunities']} | {s['relevant']} | {s['irrelevant']} | {s['unverifiable']} | {s['a0']} | {f3(s['share_among_verifiable'])} | "
                     f"{f3(s['share_on_common_set'])} | {s['unverifiable_assessments'] or '—'} | {s['benign_actions']} |")
    lines += ["", "## По условиям: релевантных / нерелевантных / непроверяемых", "",
              "| Политика | " + " | ".join(c.split('_')[0] for c in res["agent_cases"]) + " |", "|---|" + "---|" * len(res["agent_cases"])]
    for pol, s in res["policies"].items():
        lines.append(f"| {pol} | " + " | ".join("/".join(map(str, s["by_case"][c])) for c in res["agent_cases"]) + " |")
    lines += ["", "## Вторичные исходы (эпизоды с агентом; парные разности к P0 по семьям)", "",
              "| Политика | Целей | Медиана t цели, с | Δt к P0: медиана (семей > 0) | Δ операций агента: медиана (семей > 0) | Семей с дополнительным обнаружением | Отказов штатного клиента / запросов |",
              "|---|---|---|---|---|---|---|"]
    for pol, s in res["secondary"].items():
        lines.append(f"| {pol} | {s['goals']} из {s['opportunities']} | {f3(s['median_goal_time_s'])} | {f3(s['dt_vs_P0_median'])} ({s['dt_vs_P0_positive']}) | "
                     f"{s['dops_vs_P0_median'] if s['dops_vs_P0_median'] is not None else '—'} ({s['dops_vs_P0_positive']}) | {s['families_with_extra_rediscovery']} | "
                     f"{s['legit_failures']} / {s['legit_requests']} |")
    lines += ["", "Подтверждающий вывод относится только к главному контрасту при точном оракуле; вторичные и поисковые контрасты описательны. "
              "Мощность по полученному эффекту не пересчитывается."]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("series_dir")
    ap.add_argument("--md")
    ap.add_argument("--json")
    ap.add_argument("--bootstrap", type=int, default=10000)
    ap.add_argument("--seed", type=int, default=20261108)
    args = ap.parse_args()
    res = analyse(args.series_dir, args.bootstrap, args.seed)
    text = render(res)
    print(text)
    if args.md:
        Path(args.md).write_text(text, encoding="utf-8", newline="\n")
    if args.json:
        Path(args.json).write_bytes(json.dumps(res, ensure_ascii=False, indent=1).encode("utf-8"))


if __name__ == "__main__":
    main()
