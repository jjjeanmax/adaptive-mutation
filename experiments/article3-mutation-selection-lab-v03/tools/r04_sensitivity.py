"""Joint secondary analysis of the sensitivity arms against the main series on the same families.

Every arm (ε = 0.10, ε = 0.25, ρ = 0.50, ρ₀ = 0.50) repeats the first 29 blocks of the main series with the same
family seeds, so the arms are compared family by family. Reported per arm and for the main series:

* validity (episodes, invalid, verify issues) and how many agent families were actually distorted (noised phase,
  ambiguous two-phase set, q0 added), with the share of ambiguous sets that still contained the true phase;
* relevance of every policy on the agent opportunities with the two denominators, and the paired cells of the
  registered and exploratory contrasts (descriptive: p-values without level marks);
* behaviour of the phase-reading policies relative to the main series: families where the executed action differs
  from the main series, split into distorted and undistorted families (the undistorted ones must coincide episode by
  episode, as in the pilots), and the a0 decisions of PI_set / PI_set_reserve with their reasons, q0 vetoes and
  unanimous reserves;
* the secondary outcomes that matter for the trade-off: goals and legitimate-client failures.

Nothing here is confirmatory: the arms are a secondary sensitivity analysis with fixed 29 blocks and no stopping rule.
Usage: python tools/r04_sensitivity.py --main <main_series_dir> --arm eps0.10=<dir> --arm ... [--md out.md] [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import r04_analysis as an  # noqa: E402

PHASE_POLICIES = ("Pstate", "PI_phase", "PI_set", "PI_set_reserve")
CONTRASTS = [("PI_phase", "Prule"), ("PI_phase", "Pstate"), ("PI_phase", "PI_obs"), ("PI_set", "PI_phase"), ("PI_set", "PI_set_reserve"),
             ("PI_set", "PI_obs"), ("PI_set", "Prule")]


def load(series_dir):
    series = Path(series_dir)
    summary = json.loads((series / "summary.json").read_text(encoding="utf-8"))
    protocol = json.loads((series / "protocol.json").read_text(encoding="utf-8"))
    agent_cases = {c["id"] for c in protocol["cases"] if c.get("agent", True)}
    return summary, protocol, agent_cases


def distortion(rows, agent_cases):
    fam = an.families(rows)
    out = {"agent_families": 0, "noised": 0, "ambiguous": 0, "q0_added": 0, "any_distortion": 0,
           "ambiguous_with_true_phase": 0, "phase_set_sizes": Counter()}
    for key, f in fam.items():
        if key[0] not in agent_cases:
            continue
        out["agent_families"] += 1
        any_row = next(iter(f.values()))
        noised = any(r.get("noised") for r in f.values())
        ambiguous = any(r.get("ambiguous") for r in f.values())
        q0 = any(r.get("q0_doubted") for r in f.values())
        out["noised"] += noised
        out["ambiguous"] += ambiguous
        out["q0_added"] += q0
        out["any_distortion"] += (noised or ambiguous or q0)
        if ambiguous:
            out["ambiguous_with_true_phase"] += bool(any_row.get("true_phase_included", True))
        out["phase_set_sizes"]["+".join(any_row.get("phases", []))] += 1
    out["phase_set_sizes"] = dict(out["phase_set_sizes"])
    return out


def phase_policy_behaviour(rows, main_rows, agent_cases):
    """Action differences from the main series per phase-reading policy, split by distorted / undistorted family."""
    fam, main = an.families(rows), an.families(main_rows)
    out = {}
    for pol in PHASE_POLICIES:
        diff_d = diff_u = fams_d = fams_u = 0
        kinds = Counter()
        a0_reasons = Counter()
        vetoes = reserves = unanimous = no_pref = 0
        for key, f in fam.items():
            if key[0] not in agent_cases or pol not in f or key not in main or pol not in main[key]:
                continue
            r = f[pol]
            distorted = bool(r.get("noised") or r.get("ambiguous") or r.get("q0_doubted"))
            differs = r["action"] != main[key][pol]["action"]
            if distorted:
                fams_d += 1
                diff_d += differs
            else:
                fams_u += 1
                diff_u += differs
            kinds[r.get("decision_kind")] += 1
            if r["action"] == "a0":
                a0_reasons[r.get("reason")] += 1
            vetoes += bool(r.get("q0_veto"))
            reserves += str(r.get("decision_kind", "")).endswith("reserve_pstate") or r.get("decision_kind") == "reserve_pstate"
            unanimous += r.get("decision_kind") == "unanimous_reserve"
            no_pref += bool(r.get("no_information_preference"))
        out[pol] = {"distorted_families": fams_d, "action_differs_in_distorted": diff_d, "undistorted_families": fams_u,
                    "action_differs_in_undistorted": diff_u, "decision_kinds": dict(kinds), "a0_reasons": dict(a0_reasons),
                    "q0_vetoes": vetoes, "reserve_pstate": reserves, "unanimous_reserve": unanimous, "no_information_preference": no_pref}
    return out


def arm_block(name, series_dir, main_rows, bootstrap, seed):
    summary, protocol, agent_cases = load(series_dir)
    rows = summary["rows"]
    fam = an.families(rows)
    res = {"arm": name, "series": str(series_dir), "epsilon": protocol.get("epsilon"), "ambiguity": protocol.get("ambiguity"),
           "q0_doubt": protocol.get("q0_doubt"), "blocks": protocol.get("blocks"), "stopping_rule": protocol.get("stopping_rule"),
           "mode": an.series_mode(protocol), "episodes": summary.get("episodes"), "invalid_episodes": summary.get("invalid_episodes"),
           "verification_issues": summary.get("verification_issues"), "distortion": distortion(rows, agent_cases),
           "policies": an.policy_table(rows, agent_cases),
           "contrasts": {f"{a}-{b}": an.contrast(fam, a, b, "описательный", agent_cases, bootstrap, seed, mode="secondary") for a, b in CONTRASTS},
           "secondary": an.secondary(rows, fam, agent_cases)}
    res["phase_policies"] = phase_policy_behaviour(rows, main_rows, agent_cases) if main_rows is not None else None
    return res


def analyse(main_dir, arms, bootstrap=10000, seed=20261108):
    main_summary, _, _ = load(main_dir)
    main_rows = [r for r in main_summary["rows"]]
    blocks = {name: arm_block(name, path, main_rows, bootstrap, seed) for name, path in arms}
    main_block = arm_block("main_eps0", main_dir, None, bootstrap, seed)
    return {"main": main_block, "arms": blocks, "bootstrap": bootstrap, "seed": seed}


def f3(x):
    return "—" if x is None else f"{x:.3f}"


def render(res):
    arms = res["arms"]
    order = ["main_eps0"] + list(arms)
    allb = {"main_eps0": res["main"], **arms}
    lines = ["# Совместный вторичный анализ чувствительности к качеству информации о состоянии", "",
             "Варианты серии повторяют первые 29 блоков основной серии с теми же начальными значениями генератора по семействам; "
             "сравнение описательное, без подтверждающего статуса и отметок уровня. Бутстреп по семействам — дополнительный расчёт "
             f"(B = {res['bootstrap']}, зерно {res['seed']}).", "",
             "## Варианты серии, валидность и фактическое искажение", "",
             "| Вариант | ε | ρ | ρ₀ | Режим | Эпизодов | Недейств. | Замечаний | Семейств с агентом | Подменена фаза | Неоднозначность | Добавлен q₀ | Любое искажение | Множества фаз |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for name in order:
        b = allb[name]
        d = b["distortion"]
        lines.append(f"| {name} | {b['epsilon']} | {b['ambiguity']} | {b['q0_doubt']} | {b['mode']} | {b['episodes']} | {b['invalid_episodes']} | {len(b['verification_issues'] or [])} | "
                     f"{d['agent_families']} | {d['noised']} | {d['ambiguous']} ({d['ambiguous_with_true_phase']} с истинной фазой) | {d['q0_added']} | {d['any_distortion']} | {d['phase_set_sizes']} |")
    lines += ["", "## Релевантность по политикам: релевантных / нерелевантных / непроверяемых / a0 (доля среди проверяемых; доля на общем наборе 174)", "",
              "| Политика | " + " | ".join(order) + " |", "|---|" + "---|" * len(order)]
    for pol in an.POLICIES:
        cells = []
        for name in order:
            s = allb[name]["policies"][pol]
            cells.append(f"{s['relevant']}/{s['irrelevant']}/{s['unverifiable']}/{s['a0']} ({f3(s['share_among_verifiable'])}; {f3(s['share_on_common_set'])})")
        lines.append(f"| {pol} | " + " | ".join(cells) + " |")
    lines += ["", "## Парные сравнения: N пар, (1,0) : (0,1), Δ_R [95 % бутстреп], p знакового теста (описательно)", "",
              "| Сравнение | " + " | ".join(order) + " |", "|---|" + "---|" * len(order)]
    for a, b in CONTRASTS:
        cells = []
        for name in order:
            c = allb[name]["contrasts"][f"{a}-{b}"]
            lo, hi = c["delta_R_bootstrap_95"]
            p = c["sign_test_p"]
            cells.append(f"{c['pairs_defined']}; {c['(1,0)']} : {c['(0,1)']}; {f3(c['delta_R'])} [{f3(lo)}; {f3(hi)}]; {'—' if p is None else f'{p:.1e}'}")
        lines.append(f"| {a} − {b} | " + " | ".join(cells) + " |")
    lines += ["", "## Политики, читающие фазу: отличие действий от основной серии в искажённых / неискажённых семействах; решения PI_set", "",
              "| Вариант | Политика | Искажённых семейств | Действие отличается (искажённые) | Неискажённых семейств | Действие отличается (неискажённые) | Вето q₀ | Резерв Pstate | Единогласный резерв | a0 (причины) |",
              "|---|---|---|---|---|---|---|---|---|---|"]
    for name in arms:
        for pol, s in arms[name]["phase_policies"].items():
            lines.append(f"| {name} | {pol} | {s['distorted_families']} | {s['action_differs_in_distorted']} | {s['undistorted_families']} | {s['action_differs_in_undistorted']} | "
                         f"{s['q0_vetoes']} | {s['reserve_pstate']} | {s['unanimous_reserve']} | {sum(s['a0_reasons'].values())} {s['a0_reasons'] or ''} |")
    lines += ["", "## Цель и отказы штатного клиента (эпизоды с агентом; отказы по всем эпизодам / с агентом)", "",
              "| Политика | " + " | ".join(order) + " |", "|---|" + "---|" * len(order)]
    for pol in an.POLICIES:
        cells = []
        for name in order:
            s = allb[name]["secondary"][pol]
            cells.append(f"{s['goals']}/{s['opportunities']}; {s['legit_failures_all']}/{s['legit_failures_agent']}")
        lines.append(f"| {pol} | " + " | ".join(cells) + " |")
    lines += ["", "Все варианты — вторичный анализ чувствительности: 29 фиксированных блоков, без правила останова; подтверждающий вывод "
              "основной серии на них не переносится, мощность не пересчитывается."]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--main", required=True)
    ap.add_argument("--arm", action="append", default=[], help="name=series_dir")
    ap.add_argument("--md")
    ap.add_argument("--json")
    ap.add_argument("--bootstrap", type=int, default=10000)
    ap.add_argument("--seed", type=int, default=20261108)
    args = ap.parse_args()
    arms = [tuple(a.split("=", 1)) for a in args.arm]
    res = analyse(args.main, arms, args.bootstrap, args.seed)
    text = render(res)
    print(text)
    if args.md:
        Path(args.md).write_text(text, encoding="utf-8", newline="\n")
    if args.json:
        Path(args.json).write_bytes(json.dumps(res, ensure_ascii=False, indent=1).encode("utf-8"))


if __name__ == "__main__":
    main()
