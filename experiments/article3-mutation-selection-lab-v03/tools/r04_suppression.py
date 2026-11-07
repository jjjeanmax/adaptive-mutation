"""How often the information rule had no positive forecast, and how often it abstained — with exact denominators.

Reads the saved decision records of a run directory (``runs/*.json`` or ``raw_runs.zip``). Every record stores the
diagnostic candidates of all information selectors (pi_phase, pi_obs and, when present, pi_set) regardless of the
policy that actually executed the episode, so two kinds of counts are reported separately:

* over all saved snapshots (diagnostic): active hypotheses whose forecast u is zero for every action, with the reason,
  and snapshots without an information choice (``information_action`` is None);
* over the selector's own episodes (the executing policy is the selector's policy): no information choice, reserve
  used (``fallback_used``) and the final action a0 of the executed decision.

Reasons of a zero forecast are classified from the explicit fields of the hypothesis with a fixed priority, because
the builder stores an incomplete hypothesis with ``paths == [[]]`` and a gateway-capable one with an extra empty path:
already_stale (V_t = 0) > incomplete > gateway_path > empty_path_bypass (an empty path without gateway or
incompleteness: an unknown bypass) > not_affected_by_catalogue. All applicable flags are also counted.
Nothing here changes a decision; it is a description of the saved records (Consensus review of v0.5.1, formula (2)).
"""
from __future__ import annotations

import argparse
import json
import zipfile
from collections import Counter
from pathlib import Path

SELECTORS = {"pi_phase": "PI_phase", "pi_obs": "PI_obs", "pi_set": "PI_set"}
PRIORITY = ("already_stale", "incomplete", "gateway_path", "empty_path_bypass")


def load_runs(root):
    root = Path(root)
    if (root / "runs").is_dir():
        for p in sorted((root / "runs").glob("*.json")):
            yield p.name, json.loads(p.read_text(encoding="utf-8"))
    elif (root / "raw_runs.zip").exists():
        with zipfile.ZipFile(root / "raw_runs.zip") as z:
            for name in sorted(n for n in z.namelist() if n.startswith("runs/") and n.endswith(".json")):
                yield name.split("/")[-1], json.loads(z.read(name).decode("utf-8"))
    else:
        raise SystemExit("no runs/ directory or raw_runs.zip under " + str(root))


def flags(h):
    """Every explicit condition that zeroes the forecast of a hypothesis."""
    out = []
    if h.get("already_stale"):
        out.append("already_stale")
    if not h.get("complete", True):
        out.append("incomplete")
    if h.get("gateway_available"):
        out.append("gateway_path")
    if any(len(p) == 0 for p in h.get("paths", [])) and not h.get("gateway_available") and h.get("complete", True):
        out.append("empty_path_bypass")
    return out


def classify(h, u_by_action):
    """Primary reason of u = 0 for every action (fixed priority), or None when some action has u = 1."""
    if any(u_by_action.get(a, {}).get(h["id"], 0) == 1 for a in u_by_action):
        return None
    present = flags(h)
    for reason in PRIORITY:
        if reason in present:
            return reason
    return "not_affected_by_catalogue"


def new_stats():
    return {"snapshots": 0, "hypotheses": 0, "active": 0, "zero_active": 0, "reasons": Counter(), "flags": Counter(),
            "no_information_choice_all_snapshots": 0, "no_information_reasons": Counter(),
            "own_episodes": 0, "own_no_information_choice": 0, "own_reserve_used": 0, "own_final_a0": 0}


def analyse(root):
    per = {s: new_stats() for s in SELECTORS}
    for name, r in load_runs(root):
        d = r["controller_decision"]
        executing = r["spec"]["policy"]
        for s, policy in SELECTORS.items():
            cand = d.get("candidates", {}).get(s)
            if not cand or "detail" not in cand:
                continue
            st = per[s]
            st["snapshots"] += 1
            u = cand.get("u", {})
            for h in cand["detail"].get("hypotheses", []):
                st["hypotheses"] += 1
                if not h.get("active", True):
                    continue
                st["active"] += 1
                why = classify(h, u)
                if why:
                    st["zero_active"] += 1
                    st["reasons"][why] += 1
                    for f in flags(h):
                        st["flags"][f] += 1
            no_choice = cand.get("information_action") is None
            if no_choice:
                st["no_information_choice_all_snapshots"] += 1
                st["no_information_reasons"][cand.get("reason")] += 1
            if executing == policy:
                st["own_episodes"] += 1
                st["own_no_information_choice"] += int(no_choice)
                st["own_reserve_used"] += int(bool(cand.get("fallback_used")))
                st["own_final_a0"] += int(d.get("selected_action") == "a0")
    return per


def render(root, per):
    lines = [f"## Подавление прогноза u_t и воздержания в записях `{root}`", "",
             "| Селектор | Снимков | Гипотез | Активных | Активных с u = 0 для всех действий (причины) | Нет информационного выбора на всех снимках (причины) | Собственных эпизодов | Нет информационного выбора в своих эпизодах | Резерв в своих эпизодах | Итоговое a0 в своих эпизодах |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for s, st in per.items():
        if not st["snapshots"]:
            continue
        reasons = "; ".join(f"{k}: {v}" for k, v in sorted(st["reasons"].items())) or "—"
        nir = "; ".join(f"{k}: {v}" for k, v in sorted(st["no_information_reasons"].items())) or "—"
        lines.append(f"| {s} | {st['snapshots']} | {st['hypotheses']} | {st['active']} | {st['zero_active']} ({reasons}) | "
                     f"{st['no_information_choice_all_snapshots']} ({nir}) | {st['own_episodes']} | {st['own_no_information_choice']} | "
                     f"{st['own_reserve_used']} | {st['own_final_a0']} |")
    lines += ["", "Три разных величины: отсутствие информационного выбора (диагностика на снимке), использование резерва "
              "(в собственных эпизодах) и фактическое отсутствие мутации (итоговое a0 исполненного решения). Причины u = 0 "
              "по приоритету: already_stale (V_t = 0) > incomplete > gateway_path > empty_path_bypass (пустой путь без шлюза "
              "и неполноты: неописанный обход) > not_affected_by_catalogue.", ""]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("roots", nargs="+", help="run directories (with runs/ or raw_runs.zip)")
    ap.add_argument("--json", help="write the machine-readable counts here")
    args = ap.parse_args()
    out = {}
    for root in args.roots:
        per = analyse(root)
        print(render(root, per))
        out[root] = {s: {k: (dict(v) if isinstance(v, Counter) else v) for k, v in st.items()} for s, st in per.items()}
    if args.json:
        Path(args.json).write_bytes(json.dumps(out, ensure_ascii=False, indent=1).encode("utf-8"))


if __name__ == "__main__":
    main()
