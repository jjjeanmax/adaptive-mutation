"""Compare lab03 r04 arms with different oracle noise epsilon (stdlib only).

Usage: python r04_eps_compare.py summary_eps0.json summary_eps0.1.json ...
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

POLICIES = ("PE", "PS", "Pstate", "Prule", "PI_obs", "PI_phase", "PI_set", "PI_set_reserve")


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def load(path):
    s = json.loads(Path(path).read_text(encoding="utf-8"))
    eps, rho = None, 0.0
    proto = Path(path).parent / "protocol.json"
    if proto.is_file():
        p = json.loads(proto.read_text(encoding="utf-8"))
        eps, rho, q0d = p.get("epsilon"), p.get("ambiguity", 0.0) or 0.0, p.get("q0_doubt", 0.0) or 0.0
    label = f"eps={eps}" + (f",rho={rho}" if rho else "") + (f",q0={q0d}" if q0d else "")
    return label, s


def main(paths):
    arms = [load(p) for p in paths]
    arms.sort(key=lambda a: a[0])
    print("# r04 oracle-noise comparison\n")
    headers = ["policy"] + [f"{a[0]} relevant/mutations" for a in arms]
    body = []
    for p in POLICIES:
        line = [p]
        for eps, s in arms:
            b = s["by_policy"].get(p)
            if b is None:
                line.append("-")
                continue
            mut = b["relevant"] + b["irrelevant"] + b["unverifiable"]
            line.append(f"{b['relevant']}/{mut}" + (f" ({b['relevant']/mut:.2f})" if mut else ""))
        body.append(line)
    print(table(headers, body) + "\n")

    print("## Noised phases and their effect on state-using policies\n")
    body = []
    for eps, s in arms:
        rows = s["rows"]
        noised = [r for r in rows if r["noised"]]
        state_rows = [r for r in noised if r["policy"] in ("Pstate", "PI_phase")]
        body.append([eps, len(noised), len(state_rows),
                     sum(r["relevant"] is True for r in state_rows), sum(r["relevant"] is False for r in state_rows),
                     sum(r["action"] == "a0" for r in state_rows),
                     "; ".join(f"{k}:{v}" for k, v in sorted(Counter(f"{r['stage']}->{r['phase']}" for r in noised).items()))])
    print(table(["arm", "noised episodes", "of them Pstate/PI_phase", "relevant", "irrelevant", "a0", "stage->delivered"], body) + "\n")
    print("## Multiphase (ambiguity) episodes by arm\n")
    body = []
    for eps, s in arms:
        multi = [r for r in s["rows"] if r.get("phase_set_size", 1) > 1]
        body.append([eps, len(multi), s.get("multiphase_families"), s.get("families"),
                     sum(r["policy"] == "PI_set" and r["action"] == "a0" for r in multi),
                     "; ".join(f"{k}:{v}" for k, v in sorted(Counter(r["decision_kind"] for r in multi if r["policy"] == "PI_set").items())) if multi else ""])
    print(table(["arm", "multiphase episodes", "multiphase families", "families", "PI_set a0 in them", "PI_set decision kinds"], body) + "\n")

    print("## Paired PI_phase contrasts by arm\n")
    body = []
    for eps, s in arms:
        for key in ("paired_relevance_PI_phase_minus_Prule", "paired_relevance_PI_phase_minus_Pstate", "paired_relevance_PI_phase_minus_PI_obs",
                    "paired_relevance_PI_set_minus_PI_phase", "paired_relevance_PI_set_minus_PI_obs"):
            d = s.get(key)
            if d is None:
                continue
            body.append([eps, key.replace("paired_relevance_", ""), d["(1,0)"], d["(0,1)"], d["difference"]])
    print(table(["arm", "contrast", "(1,0)", "(0,1)", "difference"], body) + "\n")

    print("## Legitimate client failures by policy and arm\n")
    body = []
    for p in ("P0",) + POLICIES:
        line = [p]
        for eps, s in arms:
            sub = [r for r in s["rows"] if r["policy"] == p]
            line.append(f"{sum(r['legit_work_failures'] for r in sub)}/{sum(r['legit_work_requests'] for r in sub)}")
        body.append(line)
    print(table(["policy"] + [a[0] for a in arms], body) + "\n")

    print("## Validity by arm\n")
    body = [[eps, s["episodes"], s["invalid_episodes"], len(s["verification_issues"]), s.get("oracle_vs_agent_log_disagreements")]
            for eps, s in arms]
    print(table(["arm", "episodes", "invalid", "replay issues", "oracle vs agent log disagreements"], body))


if __name__ == "__main__":
    main(sys.argv[1:])
