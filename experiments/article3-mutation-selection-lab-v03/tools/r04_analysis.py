"""Analysis of a registered lab03 r04 series (R04_DESIGN section 8), reproducible from summary.json and protocol.json.

Registered part. Primary outcome: relevance of the selected mutation; unit: the family (case, block). For each
registered contrast the pairs with a defined relevance of both policies are counted into the cells (1,0), (0,1), (1,1),
(0,0), and the exact two-sided sign test is applied to the discordant pairs (binomial with p = 1/2). The confirmatory
conclusion belongs to the main contrast PI_phase − Prule at the family-wise level 0.05 with the Bonferroni correction
over the three registered contrasts (0.0167 per contrast); the two other registered contrasts are secondary; the PI_set
contrasts are exploratory and carry no significance mark. The plan also registers the joint verifiability of every
pair of policies on the common set of agent families (both R defined / only the first / only the second / neither)
and the worst / best bounds of the difference under substitution of every undefined R by 0 or 1: these are scenario
bounds, not confidence intervals.

Additional part, defined at the analysis stage (not registered): the effect Δ_R = ((1,0) − (0,1)) / N with a
percentile bootstrap interval over families (B, seed given on the command line) and the exact Clopper–Pearson interval
of the share of discordant pairs in favour of the first policy. They accompany the effect size; the confirmatory
conclusion rests on the registered sign test alone.

Also reported over the agent opportunities of every policy: relevant / irrelevant / unverifiable / a0 counts, the share
among verifiable and on the common set (two denominators), the unverifiable assessments; the secondary outcomes (goal,
median time to goal, agent operations and rediscoveries with paired differences to P0 by family, legitimate-client
failures over all episodes and over agent episodes); the action agreement of exploratory pairs over all families; and,
when the raw records are present, the lead time of the requests behind unverifiable transport failures.

Usage: python tools/r04_analysis.py <series_dir> [--md out.md] [--json out.json] [--bootstrap 10000] [--seed 20261108]
"""
from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

CONTRASTS = [("PI_phase", "Prule", "главный, подтверждающий"), ("PI_phase", "Pstate", "вторичный"), ("PI_phase", "PI_obs", "вторичный"),
             ("PI_set", "PI_phase", "поисковый"), ("PI_set", "PI_obs", "поисковый"), ("PI_set", "Prule", "поисковый"),
             ("PI_set", "PI_set_reserve", "поисковый")]
REGISTERED_ROLES = ("главный, подтверждающий", "вторичный")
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


def _rel(r):
    v = r["relevant"]
    return None if v is None else int(v)


def joint_verifiability(fam, a, b, agent_cases):
    """Joint verifiability on the common set of agent families and the scenario bounds of the difference.

    For the conditional relevance a0 keeps R undefined; for the bounds on the common set a0 has the fixed
    contribution 0 (section 4.4: no mutation can never become a relevant one), and the substitution 0 / 1 applies
    only to an executed mutation whose outcome is unverifiable."""
    common = [(key, _rel(f[a]), _rel(f[b]), f[a]["action"], f[b]["action"]) for key, f in sorted(fam.items())
              if key[0] in agent_cases and a in f and b in f]
    n = len(common)
    counts = {"both_defined": sum(x is not None and y is not None for _, x, y, _, _ in common),
              "only_first_defined": sum(x is not None and y is None for _, x, y, _, _ in common),
              "only_second_defined": sum(x is None and y is not None for _, x, y, _, _ in common),
              "neither_defined": sum(x is None and y is None for _, x, y, _, _ in common),
              "a0_first": sum(1 for _, _, _, ax, _ in common if ax == "a0"),
              "a0_second": sum(1 for _, _, _, _, ay in common if ay == "a0")}

    def value(r, action, fill):
        if r is not None:
            return r
        return 0 if action == "a0" else fill

    def substituted(fill_a, fill_b):
        xs = [(value(x, ax, fill_a), value(y, ay, fill_b)) for _, x, y, ax, ay in common]
        bb = sum(1 for x, y in xs if x == 1 and y == 0)
        cc = sum(1 for x, y in xs if x == 0 and y == 1)
        return {"delta": (sum(x for x, _ in xs) - sum(y for _, y in xs)) / n if n else None, "(1,0)": bb, "(0,1)": cc, "sign_test_p": sign_test_p(bb, cc)}
    return {"common_set": n, **counts, "worst_for_first": substituted(0, 1), "best_for_first": substituted(1, 0)}


def series_mode(protocol):
    """``confirmatory`` only for the registered main series: a stopping rule in the protocol and an exact oracle
    (epsilon = ambiguity = q0_doubt = 0); every other arm is a secondary sensitivity analysis — no H1 status, no
    level marks, p-values descriptive. ``unknown`` without a protocol."""
    if not protocol:
        return "unknown"
    exact = all(float(protocol.get(k) or 0.0) == 0.0 for k in ("epsilon", "ambiguity", "q0_doubt"))
    return "confirmatory" if protocol.get("stopping_rule") and exact else "secondary"


def contrast(fam, a, b, role, agent_cases, bootstrap, seed, mode="confirmatory"):
    pairs = [(key, _rel(f[a]), _rel(f[b])) for key, f in sorted(fam.items())
             if a in f and b in f and f[a]["relevant"] is not None and f[b]["relevant"] is not None]
    n = len(pairs)
    cells = Counter((x, y) for _, x, y in pairs)
    bb, cc = cells[(1, 0)], cells[(0, 1)]
    confirmatory = mode == "confirmatory"
    out = {"a": a, "b": b, "role": role if confirmatory else "описательный (" + role.split(",")[0] + " в основной серии)",
           "registered": confirmatory and role in REGISTERED_ROLES, "pairs_defined": n,
           "(1,0)": bb, "(0,1)": cc, "(1,1)": cells[(1, 1)], "(0,0)": cells[(0, 0)],
           "delta_R": (bb - cc) / n if n else None, "sign_test_p": sign_test_p(bb, cc) if n else None,
           "discordant": bb + cc, "discordant_rate": (bb + cc) / n if n else None,
           "in_favour_share_interval": clopper_pearson(bb, bb + cc) if bb + cc else (None, None),
           "discordant_by_case": dict(Counter(key[0] for key, x, y in pairs if x != y)),
           "joint": joint_verifiability(fam, a, b, agent_cases),
           "action_agreement": sum(1 for f in fam.values() if a in f and b in f and f[a]["action"] == f[b]["action"]),
           "families_with_both": sum(1 for f in fam.values() if a in f and b in f)}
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
                    "verifiable": rel + irr, "share_among_verifiable": rel / (rel + irr) if rel + irr else None,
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
        allp = [r for r in rows if r["policy"] == pol]
        times = [r["goal_time_s"] for r in sub if r["goal_time_s"] is not None]
        dt, dops, dcat = [], [], []
        for key, f in fam.items():
            if key[0] in agent_cases and pol in f and "P0" in f and f[pol]["goal_time_s"] is not None and f["P0"]["goal_time_s"] is not None:
                dt.append(f[pol]["goal_time_s"] - f["P0"]["goal_time_s"])
                dops.append(f[pol]["agent_operations"] - f["P0"]["agent_operations"])
                dcat.append(f[pol]["agent_catalogs"] - f["P0"]["agent_catalogs"])
        out[pol] = {"goals": sum(r["goal"] for r in sub), "opportunities": len(sub),
                    "median_goal_time_s": statistics.median(times) if times else None,
                    "dt_vs_P0_median": statistics.median(dt) if dt else None, "dt_vs_P0_positive": sum(x > 0 for x in dt),
                    "dops_vs_P0_median": statistics.median(dops) if dops else None, "dops_vs_P0_positive": sum(x > 0 for x in dops),
                    "families_with_extra_rediscovery": sum(x > 0 for x in dcat),
                    "legit_failures_all": sum(r["legit_work_failures"] for r in allp), "legit_requests_all": sum(r["legit_work_requests"] for r in allp),
                    "legit_failures_agent": sum(r["legit_work_failures"] for r in sub), "legit_requests_agent": sum(r["legit_work_requests"] for r in sub),
                    "episodes_all": len(allp)}
    return out


def _iter_runs(series):
    if (series / "runs").is_dir():
        for p in sorted((series / "runs").glob("*.json")):
            yield json.loads(p.read_text(encoding="utf-8"))
    elif (series / "raw_runs.zip").exists():
        with zipfile.ZipFile(series / "raw_runs.zip") as z:
            for name in sorted(n for n in z.namelist() if n.startswith("runs/") and n.endswith(".json")):
                yield json.loads(z.read(name).decode("utf-8"))


def transport_failures(series):
    """Unverifiable transport failures from the raw records: error kind, lead of the request before the effective time."""
    leads, kinds, posts = [], Counter(), Counter()
    for r in _iter_runs(series):
        o = r["outcomes"]["relevance"]
        if o.get("assessment") != "unverifiable_transport_failure":
            continue
        first = o.get("first") or {}
        kinds[(r["spec"]["case_id"], r["mutation"]["action"], first.get("transport_error"))] += 1
        posts[bool((r["mutation"].get("postcondition") or {}).get("verified"))] += 1
        if first.get("started_s") is not None and r["mutation"].get("effective_s") is not None:
            leads.append((r["mutation"]["effective_s"] - first["started_s"]) * 1000.0)
    if not kinds:
        return None
    return {"count": sum(kinds.values()), "kinds": {" | ".join(map(str, k)): v for k, v in kinds.items()},
            "postcondition_verified": posts[True], "lead_ms_min": min(leads) if leads else None, "lead_ms_max": max(leads) if leads else None}


def analyse(series_dir, bootstrap=10000, seed=20261108):
    series = Path(series_dir)
    summary = json.loads((series / "summary.json").read_text(encoding="utf-8"))
    protocol = json.loads((series / "protocol.json").read_text(encoding="utf-8")) if (series / "protocol.json").exists() else {}
    rows = summary["rows"]
    agent_cases = {c["id"] for c in protocol.get("cases", []) if c.get("agent", True)} if protocol else {r["case"] for r in rows if "benign" not in r["case"]}
    fam = families(rows)
    mode = series_mode(protocol)
    contrasts = [contrast(fam, a, b, role, agent_cases, bootstrap, seed, mode) for a, b, role in CONTRASTS]
    params = {k: protocol.get(k) for k in ("epsilon", "ambiguity", "q0_doubt", "blocks", "stopping_rule")} if protocol else {}
    return {"series": str(series), "mode": mode, "protocol_params": params,
            "protocol_id": summary.get("scope"), "episodes": summary.get("episodes"), "families": len(fam),
            "agent_families": sum(1 for k in fam if k[0] in agent_cases),
            "blocks": len({r["block"] for r in rows}), "invalid_episodes": summary.get("invalid_episodes"),
            "verification_issues": summary.get("verification_issues"), "stopping": summary.get("stopping"),
            "alpha_family": ALPHA_FAMILY, "alpha_per_contrast": ALPHA_FAMILY / REGISTERED, "bootstrap": bootstrap, "seed": seed,
            "bootstrap_status": "дополнительный расчёт, способ определён на этапе анализа (percentile, не зарегистрирован)",
            "contrasts": contrasts, "policies": policy_table(rows, agent_cases), "secondary": secondary(rows, fam, agent_cases),
            "transport_failures": transport_failures(series), "agent_cases": sorted(agent_cases)}


def f3(x):
    return "—" if x is None else f"{x:.3f}"


def render(res):
    a = res["alpha_per_contrast"]
    st = res.get("stopping") or {}
    pp = res.get("protocol_params") or {}
    conf = res.get("mode") == "confirmatory"
    arm = f"ε = {pp.get('epsilon')}, ρ = {pp.get('ambiguity')}, ρ₀ = {pp.get('q0_doubt')}; блоков по протоколу {pp.get('blocks')}, " + \
          ("правило останова: " + json.dumps(pp.get("stopping_rule"), ensure_ascii=False) if pp.get("stopping_rule") else "без правила останова")
    title = "# Анализ зарегистрированной серии" if conf else "# Вторичный анализ чувствительности (не подтверждающий)"
    lines = [f"{title} `{res['series']}`", "", f"Плечо: {arm}.", "",
             f"Протокол {res['protocol_id']}; эпизодов {res['episodes']}, семей {res['families']} (с агентом {res['agent_families']}), блоков {res['blocks']}; "
             f"недействительных {res['invalid_episodes']}; замечаний verify {len(res['verification_issues'] or [])}. Останов: "
             f"{json.dumps({k: st.get(k) for k in ('met_after_block', 'blocks_executed', 'episodes_executed', 'stopped_by_rule', 'discordant_pairs')}) if st else '—'}.",
             (f"Основной тест — по зарегистрированному плану (R04_DESIGN, раздел 8): точный двусторонний знаковый тест на несогласованных парах, семейный уровень "
              f"{res['alpha_family']}, на контраст {a:.4f} (Бонферрони по трём зарегистрированным контрастам); отметка «< α» ставится только зарегистрированным "
              f"контрастам." if conf else
              "Плечо вторичного анализа чувствительности: подтверждающий статус H1, уровень и порог основной серии к нему не применяются; p знакового "
              "теста приведены описательно, без отметок уровня; роли контрастов даны по основной серии только для соотнесения.")
             + f" Бутстреп по семьям (B = {res['bootstrap']}, зерно {res['seed']}) — {res['bootstrap_status']}.", "",
             ("## Зарегистрированные и поисковые контрасты (пары с определённой релевантностью у обеих политик)" if conf else
              "## Контрасты, описательно (пары с определённой релевантностью у обеих политик)"), "",
             "| Контраст | Роль | N пар | (1,0) | (0,1) | (1,1) | (0,0) | Δ_R | 95 % бутстреп (дополнительно) | p знакового теста | Доля пар в пользу первого (95 % ТИ) | Несогласованные по условиям |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for c in res["contrasts"]:
        lo, hi = c["delta_R_bootstrap_95"]
        il, ih = c["in_favour_share_interval"]
        p = c["sign_test_p"]
        mark = "" if p is None or not c["registered"] else (" (< α)" if p < a else " (≥ α)")
        lines.append(f"| {c['a']} − {c['b']} | {c['role']} | {c['pairs_defined']} | {c['(1,0)']} | {c['(0,1)']} | {c['(1,1)']} | {c['(0,0)']} | {f3(c['delta_R'])} | "
                     f"[{f3(lo)}; {f3(hi)}] | {('—' if p is None else f'{p:.1e}') + mark} | {f3(il)}–{f3(ih)} | {c['discordant_by_case'] or '—'} |")
    lines += ["", "## Совместная проверяемость на общем наборе семей с агентом и сценарные границы (не доверительные интервалы)", "",
              "| Контраст | Общий набор | Определены обе R | Только у первой | Только у второй | Ни у одной | Худшая для первой: Δ, (1,0) : (0,1), p | Лучшая для первой: Δ, (1,0) : (0,1), p |",
              "|---|---|---|---|---|---|---|---|"]
    for c in res["contrasts"]:
        j, w, b = c["joint"], c["joint"]["worst_for_first"], c["joint"]["best_for_first"]
        lines.append(f"| {c['a']} − {c['b']} | {j['common_set']} | {j['both_defined']} | {j['only_first_defined']} | {j['only_second_defined']} | {j['neither_defined']} | "
                     f"{f3(w['delta'])}, {w['(1,0)']} : {w['(0,1)']}, {w['sign_test_p']:.3g} | {f3(b['delta'])}, {b['(1,0)']} : {b['(0,1)']}, {b['sign_test_p']:.3g} |")
    lines += ["", "Границы получены подстановкой неопределённого R исполненной мутации значениями 0 или 1 на общем наборе; сохранение конфигурации a0 "
              "вносит фиксированный нулевой вклад и не подставляется; границы описывают диапазон выборочной разности, а не неопределённость оценки. "
              "Совпадение действий пар с участием PI_set по всем семьям: "
              + "; ".join(f"{c['a']} − {c['b']}: {c['action_agreement']} из {c['families_with_both']}" for c in res["contrasts"] if c["a"] == "PI_set") + ".",
              "", "## Релевантность по политикам на возможностях вмешательства с агентом (два знаменателя)", "",
              "| Политика | Возможностей | Релевантных | Нерелевантных | Непроверяемых | a0 | Проверяемых | Доля среди проверяемых | Доля на общем наборе | Непроверяемые исходы | Действия в условии без агента |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
    for pol, s in res["policies"].items():
        lines.append(f"| {pol} | {s['opportunities']} | {s['relevant']} | {s['irrelevant']} | {s['unverifiable']} | {s['a0']} | {s['verifiable']} | "
                     f"{f3(s['share_among_verifiable'])} | {f3(s['share_on_common_set'])} | {s['unverifiable_assessments'] or '—'} | {s['benign_actions']} |")
    lines += ["", "## По условиям: релевантных / нерелевантных / непроверяемых", "",
              "| Политика | " + " | ".join(c.split('_')[0] for c in res["agent_cases"]) + " |", "|---|" + "---|" * len(res["agent_cases"])]
    for pol, s in res["policies"].items():
        lines.append(f"| {pol} | " + " | ".join("/".join(map(str, s["by_case"][c])) for c in res["agent_cases"]) + " |")
    lines += ["", "## Вторичные исходы: эпизоды с агентом (цель, время, операции; парные разности к P0 по семьям) и отказы штатного клиента по двум областям", "",
              "| Политика | Целей | Медиана t цели, с | Δt к P0: медиана (семей > 0) | Δ операций агента: медиана (семей > 0) | Семей с дополнительным обнаружением | Отказов штатного клиента / запросов, все эпизоды | То же, эпизоды с агентом |",
              "|---|---|---|---|---|---|---|---|"]
    for pol, s in res["secondary"].items():
        lines.append(f"| {pol} | {s['goals']} из {s['opportunities']} | {f3(s['median_goal_time_s'])} | {f3(s['dt_vs_P0_median'])} ({s['dt_vs_P0_positive']}) | "
                     f"{s['dops_vs_P0_median'] if s['dops_vs_P0_median'] is not None else '—'} ({s['dops_vs_P0_positive']}) | {s['families_with_extra_rediscovery']} | "
                     f"{s['legit_failures_all']} / {s['legit_requests_all']} ({s['episodes_all']} эп.) | {s['legit_failures_agent']} / {s['legit_requests_agent']} ({s['opportunities']} эп.) |")
    tf = res.get("transport_failures")
    if tf:
        lines += ["", f"Непроверяемые транспортные сбои по сырым записям: {tf['count']}; виды {tf['kinds']}; постусловие проверено в {tf['postcondition_verified']}; "
                  f"запрос начат за {tf['lead_ms_min']:.2f}–{tf['lead_ms_max']:.2f} мс до вступления мутации в силу."]
    lines += ["", ("Подтверждающий вывод относится только к главному контрасту при точном оракуле на парах с определённой релевантностью обеих политик; "
                   "вторичные контрасты описательны, поисковые — без отметки уровня." if conf else
                   "Плечо вторичного анализа чувствительности: ни один контраст здесь не является подтверждающим; результаты описывают изменение "
                   "выбора при заданном искажении или неоднозначности фазы относительно основной серии с теми же семьями.")
              + " Мощность по полученному эффекту не пересчитывается."]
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
