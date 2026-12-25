"""Divergence analysis of pilot 76, edition 3 (fixed roles A regular / B additional, targeted per-task rotation).

Program enumerated: function `decide` of loop_v35.py, branch 6e51a94, SHA-256 checked below, imported only in a
SEPARATE interpreter (-I -B); this script never imports it.  Policies of the pilot, per task of a block:
  control  = decide("control_no_change", p, None)
  direct   = decide("direct_rule", p, None)            (every task of the block: same call, label not read)
  phase    = decide("phase_rule", p, estimated label of that task)
  diag_ref = decide("reference_phase", p, reference label of that task)   diagnostic upper bound, not a policy
Reference label (checker only): B active iff B has not reached its goal at the observe snapshot; A quiet always.

The outcome model of the planned format v3.8 is a design assumption written here, not a program of the stand:
  - rotation of A before its scheduled part after the decision: one 410 refusal, one renewal, A repeats, A delivered;
  - rotation of B while B is running (goal not reached): B gets 410, does not renew -> not_delivered_confirmed;
  - rotation of B after its goal: nothing;
  - no rotation: A delivered, no loss; B delivered.
It assumes the rotation is recorded before the task's next part and full coverage; otherwise the pilot records
"после" / unknown and the expectation does not apply.

    python -X utf8 -B enum76_r3.py  ->  enum76_r3_result.json
"""
import hashlib
import itertools
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
STAND = HERE.parent / "stand"          # common/stand of this branch (this file lives in common/pilot76)
PIN = "4b9594814b508662c40986161db8117412801f493b95b46a396fd49848881c13"
assert hashlib.sha256((STAND / "loop_v35.py").read_bytes()).hexdigest() == PIN

DRIVER = r'''
import sys, json
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import loop_v35 as L
pols = ("control_no_change", "direct_rule", "phase_rule", "reference_phase")
out = {f"{p}|{ph}": {q: L.decide(q, p, ph) for q in pols}
       for p in range(0, 1001) for ph in ("active", "quiet", None)}
print(json.dumps({"threshold": L.LOAD_THRESHOLD_PERMILLE, "phases": list(L.PHASES), "points": out}))
'''
r = subprocess.run([sys.executable, "-I", "-B", "-c", DRIVER, str(STAND)], capture_output=True, text=True, check=True)
d = json.loads(r.stdout)
T, P = d["threshold"], d["points"]
LABELS = ("active", "quiet", "None")


def dec(policy, load, label):
    return P[f"{load}|{label}"][policy]


def actions(load, lab_a, lab_b, b_running):
    ref_b = "active" if b_running else "quiet"
    return {
        "control": {"A": dec("control_no_change", load, "None"), "B": dec("control_no_change", load, "None")},
        "direct": {"A": dec("direct_rule", load, "None"), "B": dec("direct_rule", load, "None")},
        "phase": {"A": dec("phase_rule", load, lab_a), "B": dec("phase_rule", load, lab_b)},
        "diag_ref": {"A": dec("reference_phase", load, "quiet"), "B": dec("reference_phase", load, ref_b)},
    }


def outcome(act, b_running):
    rot_a, rot_b = act["A"] == "switch_variant", act["B"] == "switch_variant"
    return {"A_outcome": "delivered", "A_refusals": int(rot_a), "A_renewals": int(rot_a),
            "B_outcome": "not_delivered_confirmed" if (rot_b and b_running) else "delivered"}


res = {"program": {"file": "loop_v35.py", "rev": "6e51a94", "sha256": PIN, "function": "decide"},
       "threshold_permille": T, "frozen_phases": d["phases"], "load_range_convention": [0, 1000],
       "check_direct_ignores_label": all(dec("direct_rule", p, a) == dec("direct_rule", p, b)
                                         for p in range(1001) for a in LABELS for b in LABELS),
       "check_reference_equals_phase": all(dec("reference_phase", p, a) == dec("phase_rule", p, a)
                                           for p in range(1001) for a in LABELS)}

# 1. block domain: load x label A x label B (B state does not enter actions)
pts = [(p, a, b) for p in range(1001) for a in LABELS for b in LABELS]
pts35 = [x for x in pts if x[1] != "None" and x[2] != "None"]
for name, dom in (("block_labels_35", pts35), ("block_labels_35_and_none", pts)):
    sec = {"points": len(dom)}
    for m1, m2 in itertools.combinations(("control", "direct", "phase"), 2):
        diff = [x for x in dom if actions(x[0], x[1], x[2], True)[m1] != actions(x[0], x[1], x[2], True)[m2]]
        sec[f"{m1} vs {m2}"] = len(diff)
        sec[f"{m1} vs {m2} load_min"] = min((x[0] for x in diff), default=None)
    # condition first: direct vs phase actions differ <=> p >= T and some label != active
    sec["condition_direct_phase"] = all(
        (actions(p, a, b, True)["direct"] != actions(p, a, b, True)["phase"]) == (p >= T and (a != "active" or b != "active"))
        for p, a, b in dom)
    sec["condition_control_phase"] = all(
        (actions(p, a, b, True)["control"] != actions(p, a, b, True)["phase"]) == (p >= T and (a == "active" or b == "active"))
        for p, a, b in dom)
    sec["condition_control_direct"] = all(
        (actions(p, a, b, True)["control"] != actions(p, a, b, True)["direct"]) == (p >= T) for p, a, b in dom)
    res[name] = sec

# 2. per-cell expectation with correct labels (phase label = reference label); cells: B state x load side
TARGET = {"low": 250, "high": 750}
cells = []
for side, b_run in itertools.product(("low", "high"), (True, False)):
    load = TARGET[side]
    lab_a, lab_b = "quiet", ("active" if b_run else "quiet")
    act = actions(load, lab_a, lab_b, b_run)
    out = {m: outcome(act[m], b_run) for m in act}
    pairs = {}
    for m1, m2 in itertools.combinations(("control", "direct", "phase"), 2):
        pairs[f"{m1}-{m2}"] = {
            "action_A_differs": act[m1]["A"] != act[m2]["A"], "action_B_differs": act[m1]["B"] != act[m2]["B"],
            "B_outcome_differs": out[m1]["B_outcome"] != out[m2]["B_outcome"],
            "A_outcome_differs": out[m1]["A_outcome"] != out[m2]["A_outcome"],
            "A_loss_differs": out[m1]["A_refusals"] != out[m2]["A_refusals"]}
    cells.append({"load": side, "forecast_target_permille": load, "B": "running" if b_run else "finished",
                  "actions": act, "outcomes": out, "pairs": pairs,
                  "phase_correct_equals_diag_ref": act["phase"] == act["diag_ref"]})
res["cells_correct_labels"] = cells

# 3. estimator errors (phase against diag_ref) per cell and label pair
errs = []
for side, b_run, lab_a, lab_b in itertools.product(("low", "high"), (True, False), LABELS, LABELS):
    load = TARGET[side]
    act = actions(load, lab_a, lab_b, b_run)
    o_ph, o_ref = outcome(act["phase"], b_run), outcome(act["diag_ref"], b_run)
    o_dir = outcome(act["direct"], b_run)
    errs.append({"load": side, "B": "running" if b_run else "finished", "label_A": lab_a, "label_B": lab_b,
                 "label_correct": lab_a == "quiet" and lab_b == ("active" if b_run else "quiet"),
                 "phase_vs_ref_action": act["phase"] != act["diag_ref"],
                 "phase_vs_ref_B_outcome": o_ph["B_outcome"] != o_ref["B_outcome"],
                 "phase_vs_ref_A_loss": o_ph["A_refusals"] - o_ref["A_refusals"],
                 "direct_vs_phase_B_outcome": o_dir["B_outcome"] != o_ph["B_outcome"],
                 "direct_vs_phase_A_loss": o_dir["A_refusals"] - o_ph["A_refusals"]})
res["label_combinations"] = len(errs)
res["errors_summary"] = {
    "phase_vs_ref_B_outcome_differs": sorted({(e["load"], e["B"], e["label_B"]) for e in errs if e["phase_vs_ref_B_outcome"]}),
    "phase_vs_ref_A_extra_loss": sorted({(e["load"], e["label_A"]) for e in errs if e["phase_vs_ref_A_loss"] > 0}),
    "phase_vs_ref_action_only": sorted({(e["load"], e["B"], e["label_A"], e["label_B"]) for e in errs
                                        if e["phase_vs_ref_action"] and not e["phase_vs_ref_B_outcome"]
                                        and e["phase_vs_ref_A_loss"] == 0}),
    "low_load_any_difference": any(e["phase_vs_ref_action"] for e in errs if e["load"] == "low"),
    "direct_vs_phase_B_outcome_differs_n": sum(e["direct_vs_phase_B_outcome"] for e in errs),
    "direct_vs_phase_A_loss_differs_n": sum(e["direct_vs_phase_A_loss"] != 0 for e in errs),
    "direct_vs_phase_any_outcome_or_loss_n": sum(e["direct_vs_phase_B_outcome"] or e["direct_vs_phase_A_loss"] != 0
                                                 for e in errs),
}
res["label_errors"] = errs
# CRLF as written by the first run (Windows); fixed here so that a rerun on any system gives the same bytes
(HERE / "enum76_r3_result.json").write_text(json.dumps(res, indent=1), encoding="utf-8", newline="\r\n")
show = {k: v for k, v in res.items() if k not in ("label_errors", "cells_correct_labels")}
print(json.dumps(show, indent=1))
for c in cells:
    print(c["load"], c["B"], {m: (a["A"][0], a["B"][0]) for m, a in c["actions"].items()},
          {m: (o["A_refusals"], o["B_outcome"][:3]) for m, o in c["outcomes"].items()},
          {k: [n for n, v in p.items() if v] for k, p in c["pairs"].items()}, c["phase_correct_equals_diag_ref"])
