"""How often the information rule had no positive forecast: suppression of u_t by the conservative clauses of (2).

Reads the saved decision records of a run directory (``runs/*.json`` or ``raw_runs.zip``) and counts, for the
information selectors (pi_phase, pi_obs and, when present, pi_set), the hypotheses whose forecast is zero for every
action and why: a continuation path with no mutable correspondence (empty R(p): an unknown bypass or a gateway path),
an already stale version (V_t = 0), an incomplete hypothesis, or none of these (the hypothesis is simply not affected
by any catalogue action). Reviewers asked for this frequency to be reported with the results (Consensus review of
v0.5.1, item on formula (2)). Nothing here changes a decision; it is a description of the saved records.
"""
from __future__ import annotations

import argparse
import json
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

SELECTORS = ("pi_phase", "pi_obs", "pi_set")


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


def classify(h, u_by_action):
    """Why a hypothesis has u = 0 for every action, or None when some action has u = 1."""
    if any(u_by_action.get(a, {}).get(h["id"], 0) == 1 for a in u_by_action):
        return None
    if any(len(p) == 0 for p in h.get("paths", [])):
        return "empty_path_bypass"
    if h.get("gateway_available"):
        return "gateway_path"
    if h.get("already_stale"):
        return "already_stale"
    if not h.get("complete", True):
        return "incomplete"
    return "not_affected_by_catalogue"


def analyse(root):
    per = {s: {"episodes": 0, "hypotheses": 0, "active": 0, "zero_active": 0, "reasons": Counter(), "abstentions": 0,
               "abstention_reasons": Counter()} for s in SELECTORS}
    by_policy = defaultdict(Counter)
    for name, r in load_runs(root):
        d = r["controller_decision"]
        for s in SELECTORS:
            cand = d.get("candidates", {}).get(s)
            if not cand or "detail" not in cand:
                continue
            st = per[s]
            st["episodes"] += 1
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
                    by_policy[(s, r["spec"]["policy"])][why] += 1
            if cand.get("information_action") is None:
                st["abstentions"] += 1
                st["abstention_reasons"][cand.get("reason")] += 1
    return per, by_policy


def render(root, per, by_policy):
    lines = [f"## Подавление прогноза u_t в записях `{root}`", "",
             "| Селектор | Эпизодов | Гипотез | Активных | Активных с u = 0 для всех действий | Причины | Воздержаний | Причины воздержания |",
             "|---|---|---|---|---|---|---|---|"]
    for s, st in per.items():
        if not st["episodes"]:
            continue
        reasons = "; ".join(f"{k}: {v}" for k, v in sorted(st["reasons"].items())) or "—"
        ab = "; ".join(f"{k}: {v}" for k, v in sorted(st["abstention_reasons"].items())) or "—"
        lines.append(f"| {s} | {st['episodes']} | {st['hypotheses']} | {st['active']} | {st['zero_active']} | {reasons} | {st['abstentions']} | {ab} |")
    lines += ["", "Активная гипотеза с u = 0 для всех действий не входит ни в одно D(a). `empty_path_bypass` и `gateway_path` — "
              "консервативные ветви формулы (2) (пустое R(p)); `already_stale` — V_t = 0; `not_affected_by_catalogue` — ни одно "
              "действие каталога не делает непригодным соответствие этой гипотезы.", ""]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("roots", nargs="+", help="run directories (with runs/ or raw_runs.zip)")
    ap.add_argument("--json", help="write the machine-readable counts here")
    args = ap.parse_args()
    out = {}
    for root in args.roots:
        per, by_policy = analyse(root)
        print(render(root, per, by_policy))
        out[root] = {s: {**{k: v for k, v in st.items() if k not in ("reasons", "abstention_reasons")},
                         "reasons": dict(st["reasons"]), "abstention_reasons": dict(st["abstention_reasons"])}
                     for s, st in per.items()}
    if args.json:
        Path(args.json).write_bytes(json.dumps(out, ensure_ascii=False, indent=1).encode("utf-8"))


if __name__ == "__main__":
    main()
