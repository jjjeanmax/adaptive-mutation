"""Edition 4 of PILOT76.md, section 4: which zeros of the expectation table hold for every label and which only
for the correct label.  Reads only P/enum76_r3_result.json (the frozen `decide` is not imported again).

For every cell (load side x state of B), mode pair (K-P, K-F, P-F) and measure (B outcome, A loss = 410 count,
A outcome) it records whether the pair differs (a) with the correct labels, (b) for at least one of the 9 label
combinations of the estimator (A, B in {active, quiet, None}).  Phase outcomes for a label combination are
rebuilt from the reference outcome and the recorded phase-vs-reference differences; control never rotates.
A outcome is 'delivered' for every action by the outcome model of enum76_r3.py (function `outcome`).

    python -X utf8 -B -I zeros76_r4.py  ->  zeros76_r4_result.json
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
d = json.loads((HERE / "enum76_r3_result.json").read_text(encoding="utf-8"))
FLIP = {"delivered": "not_delivered_confirmed", "not_delivered_confirmed": "delivered"}
cells = {(c["load"], c["B"]): c for c in d["cells_correct_labels"]}
assert len(cells) == 4 and len(d["label_errors"]) == 36


def outcomes(cell, err):
    ref = cell["outcomes"]["diag_ref"]
    ph_b = FLIP[ref["B_outcome"]] if err["phase_vs_ref_B_outcome"] else ref["B_outcome"]
    ph_a = ref["A_refusals"] + err["phase_vs_ref_A_loss"]
    k = cell["outcomes"]["control"]
    p = cell["outcomes"]["direct"]
    # consistency with the recorded direct-vs-phase differences
    assert (p["B_outcome"] != ph_b) == err["direct_vs_phase_B_outcome"]
    assert p["A_refusals"] - ph_a == err["direct_vs_phase_A_loss"]
    f = {"B_outcome": ph_b, "A_refusals": ph_a, "A_outcome": "delivered"}
    return {"K": k, "P": p, "F": f}


res = {"source": "enum76_r3_result.json", "cells": []}
for (load, b), cell in sorted(cells.items(), key=lambda x: (x[0][0] != "low", x[0][1] != "running")):
    errs = [e for e in d["label_errors"] if e["load"] == load and e["B"] == b]
    assert len(errs) == 9
    row = {"load": load, "B": b, "pairs": {}}
    for m1, m2 in (("K", "P"), ("K", "F"), ("P", "F")):
        entry = {}
        for meas, key in (("B_outcome", "B_outcome"), ("A_loss", "A_refusals"), ("A_outcome", "A_outcome")):
            per = [(e["label_correct"], outcomes(cell, e)) for e in errs]
            diff = [ok for ok, o in per if o[m1][key] != o[m2][key]]
            correct = any(diff_ok for diff_ok in diff)          # differs with the correct label
            anyl = bool(diff)                                     # differs for at least one label combination
            entry[meas] = {"differs_correct_label": correct, "differs_some_label": anyl,
                           "zero_kind": ("difference" if correct else
                                         "zero_only_with_correct_label" if anyl else "zero_by_construction")}
        row["pairs"][f"{m1}-{m2}"] = entry
    res["cells"].append(row)

summary = {"zero_by_construction": [], "zero_only_with_correct_label": [], "difference_with_correct_label": []}
for row in res["cells"]:
    for pair, entry in row["pairs"].items():
        for meas, v in entry.items():
            k = {"difference": "difference_with_correct_label"}.get(v["zero_kind"], v["zero_kind"])
            summary[k].append(f"{row['load']}/{row['B']} {pair} {meas}")
res["summary"] = summary
cnt = {}
for pair in ("K-P", "K-F", "P-F"):
    cnt[pair] = {"cells_differ_correct_label": sum(any(v["differs_correct_label"] for v in r["pairs"][pair].values())
                                                   for r in res["cells"]),
                 "cells_differ_some_label": sum(any(v["differs_some_label"] for v in r["pairs"][pair].values())
                                                for r in res["cells"]),
                 "cells_B_outcome_differs_correct_label": sum(r["pairs"][pair]["B_outcome"]["differs_correct_label"]
                                                              for r in res["cells"])}
res["cell_counts"] = cnt
# CRLF as written by the first run (Windows); fixed here so that a rerun on any system gives the same bytes
(HERE / "zeros76_r4_result.json").write_text(json.dumps(res, indent=1), encoding="utf-8", newline="\r\n")
for k, v in summary.items():
    print(k, len(v))
    for x in v:
        print("   ", x)
print(json.dumps(cnt, indent=1))
