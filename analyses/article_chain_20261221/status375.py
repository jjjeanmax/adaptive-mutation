"""Post hoc HTTP response ablation on the fixed 374 binary alert cohort.

No task or phase labels. All observations, labels and predictions stay in memory.
Splits and estimators are the original 374 implementation. Complete-case refitting
uses its own training distribution, unlike merely scoring a subset of predictions.
"""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE), str(LAB)]
from capture374 import BLOB, check, crossfit, digest, fetch, stamp
from score374 import measures
from workflow_phase_link_public.secalertbench.audit import SHA256, http_method, status_class


MODELS = ("M", "R", "R_clean", "M_valid", "M_class")
PIN = "33f95305d1c42f8e615e4f94066119570859dee7eb086dff7c2273536c932ea3"


def valid(row):
    return status_class(row[3]) is not None


def complete(row):
    return valid(row) and http_method(row[1])[0] is not None


def encode(status, model):
    # A missing/invalid code is one categorical level, never an omitted record.
    group = status_class(status)
    if model == "R_clean":
        return status if group else "missing"
    if model == "M_valid":
        return "valid" if group else "missing"
    if model == "M_class":
        return group or "missing"
    raise ValueError("unexpected recoding")


def predict(x, y, metadata=None):
    raw, sizes = crossfit(x, y)
    if metadata is not None:
        seal = json.loads((HERE / "seal374.json").read_text(encoding="utf8"))
        check(metadata["sha256"] == SHA256 == PIN and metadata["source"] == BLOB,
              "archive mismatch")
        check(stamp((x, y, metadata, raw, sizes), seal["program"]) == seal,
              "374 predictions or data changed")
    predictions = [{m: row[m] for m in ("M", "R")} for row in raw]
    # Replace only coordinate 3, preserving the original smoothed estimator for R.
    for model in MODELS[2:]:
        recoded = [(*r[:3], encode(r[3], model), *r[4:]) for r in x]
        pred, folds = crossfit(recoded, y)
        check(folds == sizes, "recoding changed the split")
        for p, q in zip(predictions, pred, strict=True):
            check(p["M"] == q["M"], "recoding changed M")
            p[model] = q["R"]
    return predictions, sizes


def summarize(x, y, pred, ids):
    check(len(ids) > 0, "empty scoring stratum")
    rows, labels, selected = ([v[i] for i in ids] for v in (x, y, pred))
    scores = {}
    for model in MODELS:
        result = measures(rows, labels, selected, model)
        del result["bins"]
        for label in ("negative", "positive"):
            s = result[label]
            check(s["n"] == s["exact"] + s["excluded"] + s["ambiguous"],
                  "inconsistent strict counts")
        scores[model] = result
    return dict(rows=len(ids), attack=sum(labels), non_attack=len(ids)-sum(labels),
                types=len({r[4] for r in rows}), models=scores)


def evaluate(x, y, meta=None):
    ids = list(range(len(x)))
    strata = dict(all=ids, valid_status=[i for i in ids if valid(x[i])],
                  invalid_status=[i for i in ids if not valid(x[i])],
                  complete=[i for i in ids if complete(x[i])])
    subset = strata["complete"]
    if meta is not None:
        check(len(ids) == 8322 and len(subset) == 7423 and
              sum(http_method(r[1])[0] is not None for r in x) == 8317, "unexpected cohort")
    full, splits = predict(x, y, meta)
    report = {name: summarize(x, y, full, selected) for name, selected in strata.items()}
    for model in MODELS:
        for cls in ("positive", "negative"):
            row = report["all"]["models"][model][cls]
            for key, n in row.items():
                check(n == sum(report[g]["models"][model][cls][key]
                               for g in ("valid_status", "invalid_status")), "stratum counts")
    cx, cy = [x[i] for i in subset], [y[i] for i in subset]
    refit, reduced = predict(cx, cy)
    check(all(r["M"] == r["M_valid"] and r["R"] == r["R_clean"] for r in refit),
          "constant validity indicator or unchanged status altered predictions")
    return dict(source_sha256=meta["sha256"] if meta else None,
                full_crossfit=report, complete_crossfit=summarize(cx, cy, refit, range(len(cx))),
                full_splits=splits, complete_splits=reduced, predictions=digest(full),
                complete_predictions=digest(refit))


def self_test():
    for s in ("", "None", "0", "099", "600", "200.0", "２００"):
        check(all(encode(s, m) == "missing" for m in MODELS[2:]), "invalid code recognized")
    for s in ("100", "200", "499", "599"):
        check([encode(s, m) for m in MODELS[2:]] == [s, "valid", s[0]+"xx"], "valid code")
    x = [("tcp", method, "443", code, kind, rule) for method, code, kind, rule in (
        ("get", "200", "a", "1"), ("get", "204", "b", "2"),
        ("get", "", "a", "3"), ("get", "0", "b", "4"),
        ("", "404", "c", "5"), ("get", "500", "c", "3"))]
    y = [0, 1, 0, 1, 1, 1]
    result = evaluate(x, y)
    check([result["full_crossfit"][g]["rows"] for g in
           ("all", "valid_status", "invalid_status", "complete")] == [6, 4, 2, 3], "cohorts")
    check(result["complete_splits"] == [(1, 0, 2)] * 3 and
          result["full_splits"] == [(2, 0, 4), (2, 1, 3), (2, 1, 3)], "rule removal")
    pred, _ = predict(x, y)
    check(pred[0]["M_class"] != pred[0]["R"] and pred[2]["R_clean"] != pred[2]["R"],
          "recoding has no effect on designed contrasts")
    m = summarize(x[:2], y[:2], [{k: (1, 20) for k in MODELS},
                                 {k: (19, 20) for k in MODELS}], [0, 1])["models"]["M"]
    check(m["negative"]["exact"] == m["positive"]["exact"] == 1, "inclusive cutoffs")
    print("Synthetic validity, disjoint rules, refit, recoding and strict counts OK")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    else:
        check(len(sys.argv) == 1, "expected no arguments or --self-test")
        print(json.dumps(evaluate(*fetch()), sort_keys=True, separators=(",", ":"), allow_nan=False))
