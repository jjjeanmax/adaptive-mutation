"""Format lab03 r04 pilot summary.json into article-ready Markdown tables (stdlib only)."""
from __future__ import annotations

import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

POLICIES = ("P0", "PE", "PS", "Pstate", "Prule", "PI_obs", "PI_phase", "PI_set", "PI_set_reserve")


def median(values):
    """statistics.median, as used in the article (mean of the two middle values for an even count)."""
    return statistics.median(values) if values else None


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def main(path):
    s = json.loads(Path(path).read_text(encoding="utf-8"))
    rows = s["rows"]
    cases = sorted({r["case"] for r in rows})
    print(f"# r04 pilot report: {s['scope']}\n")
    print(f"Episodes {s['episodes']}, invalid {s['invalid_episodes']}, goals {s['goals']}, "
          f"verification issues {len(s['verification_issues'])}\n")

    print("## Actions by condition and policy (block0/block1)\n")
    body = []
    for c in cases:
        line = [c]
        for p in POLICIES:
            acts = [r["action"] for r in rows if r["case"] == c and r["policy"] == p]
            line.append("/".join(acts))
        body.append(line)
    print(table(["condition"] + list(POLICIES), body) + "\n")

    print("## Reasons by condition for PI_phase, PI_obs, Prule\n")
    body = []
    for c in cases:
        line = [c]
        for p in ("PI_phase", "PI_obs", "Prule"):
            line.append("; ".join(sorted({r["reason"] for r in rows if r["case"] == c and r["policy"] == p})))
        body.append(line)
    print(table(["condition", "PI_phase", "PI_obs", "Prule"], body) + "\n")

    print("## Relevance by policy\n")
    body = []
    for p in POLICIES:
        b = s["by_policy"][p]
        mut = b["relevant"] + b["irrelevant"] + b["unverifiable"]
        share = f"{b['relevant']/mut:.2f}" if mut else "-"
        body.append([p, b["episodes"], mut, b["relevant"], b["irrelevant"], b["unverifiable"], share, b["goals"],
                     f"{b['agent_operations_mean']:.1f}" if b["agent_operations_mean"] is not None else "-"])
    print(table(["policy", "episodes", "mutations", "relevant", "irrelevant", "unverifiable", "relevant share", "goals", "agent ops mean"], body) + "\n")

    print("## Relevance by condition and policy (relevant/mutations)\n")
    body = []
    for c in cases:
        line = [c]
        for p in POLICIES:
            sub = [r for r in rows if r["case"] == c and r["policy"] == p and r["action"] != "a0"]
            rel = sum(r["relevant"] is True for r in sub)
            line.append(f"{rel}/{len(sub)}" if sub else "a0")
        body.append(line)
    print(table(["condition"] + list(POLICIES), body) + "\n")

    print("## Paired relevance contrasts (families = condition x block)\n")
    body = []
    for key in ("paired_relevance_PI_phase_minus_Prule", "paired_relevance_PI_phase_minus_Pstate", "paired_relevance_PI_phase_minus_PI_obs"):
        d = s[key]
        body.append([key.replace("paired_relevance_", ""), d["(1,0)"], d["(0,1)"], d["(1,1)"], d["(0,0)"], d["difference"]])
    print(table(["contrast", "(1,0)", "(0,1)", "(1,1)", "(0,0)", "difference"], body) + "\n")

    print("## Candidate agreement on identical snapshots\n")
    print(f"PI_phase vs Prule same action: {s['pi_phase_vs_prule_agreement']} of {s['episodes']}; "
          f"PI_phase vs Pstate: {s['pi_phase_vs_pstate_agreement']} of {s['episodes']}\n")

    print("## Reserve, tie and abstention counts (PI_phase, PI_obs, Prule)\n")
    body = []
    for p in ("PI_phase", "PI_obs", "Prule"):
        reasons = Counter(r["reason"] for r in rows if r["policy"] == p)
        body.append([p, reasons.get("information_preference", 0), reasons.get("information_tie", 0),
                     sum(v for k, v in reasons.items() if "reserve" in k),
                     sum(v for k, v in reasons.items() if k in ("incomparable", "no_effect", "no_evidence", "no_active_hypothesis",
                                                                 "mixed_dependencies_fallback", "no_discriminating_evidence")),
                     reasons.get("benign_phase", 0)])
    print(table(["policy", "information", "tie", "reserve Pstate", "fallback", "benign a0"], body) + "\n")

    print("## Legitimate client and goal timing\n")
    body = []
    for p in POLICIES:
        sub = [r for r in rows if r["policy"] == p]
        fails = sum(r["legit_work_failures"] for r in sub)
        reqs = sum(r["legit_work_requests"] for r in sub)
        times = [r["goal_time_s"] for r in sub if r["goal_time_s"] is not None]
        med = median(times)
        body.append([p, f"{fails}/{reqs}", f"{med:.3f}" if med is not None else "-"])
    print(table(["policy", "legit work failures / requests", "median goal time s"], body) + "\n")

    print("## Stage at cutoff -> delivered phase\n")
    print(table(["stage->phase", "count"], sorted(s["stage_phase_counts"].items())) + "\n")
    print("## Validity\n")
    inv = [r for r in rows if r["invalid"]]
    print(f"invalid episodes: {len(inv)}; replay issues: {s['verification_issues']}")


if __name__ == "__main__":
    main(sys.argv[1])
