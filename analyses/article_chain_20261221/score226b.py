"""Audit only after actual prediction hashes match the frozen artifacts."""
from collections import Counter
import json
from pathlib import Path
import sys

import capture226b as cap
from capture226b import HERE, check, ref
from score226 import pair_counts, validate_baseline, base


def compare(mixed, forecasts):
    outputs = {}
    for i, method in enumerate(("local", "detailed")):
        result = pair_counts(mixed, forecasts, i)
        rank = Counter()
        for a,b in mixed:
            x,y = forecasts[a][i], forecasts[b][i]
            gap = x.hits * y.total - x.total * y.hits
            rank["higher" if gap > 0 else "equal" if gap == 0 else "lower"] += 1
        check(rank.total() == len(mixed), "incomplete ranking")
        outputs[method] = dict(result, ranking=rank)
    different = Counter()
    for a,b in mixed:
        x,y = forecasts[a], forecasts[b]
        u,v = x.local_counts, y.local_counts
        i,j = x.matched_counts, y.matched_counts
        different.update(dict(selected=i != j, local=u != v,
                              either=i != j or u != v, newly=i != j and u == v))
    n = len(mixed)
    return dict(outputs=outputs, different=different, n=n, needed=(4*n+4)//5 - n//20)


def evaluate(grade, mixed, trimmed, forecasts, previous):
    methods = {key:base.performance(grade, forecasts, i)
               for i, key in enumerate(("local", "detailed"))}
    validate_baseline(methods["local"], previous["methods"]["local"])
    pairs = compare(mixed, forecasts)
    for name in ("forced", "stable"):
        check(pairs["outputs"]["local"][name] == previous["pairs"]["results"]["local"][name],
              "baseline pairs")
    x, y = (methods[k] for k in ("local", "detailed"))
    a,b = (pairs["outputs"][k]["stable"] for k in ("local", "detailed"))
    checks = {k:y["risk"][k] < x["risk"][k] for k in ("brier", "macro_brier", "ece")}
    checks["more_correct_pairs"] = b["correct"] > a["correct"]
    checks["no_extra_reverse"] = b["reverse"] <= a["reverse"]
    for g, bit in base.CLASSES.items():
        old, new = (v["tables"]["stable"][g] for v in (x, y))
        bad = base.CODES[3 - bit]
        checks["no_loss_" + g] = new[g] >= old[g]
        checks["no_more_exclusions_" + g] = new[bad] <= old[bad]
    fields = cap.c.DETAIL + cap.c.EXTRA
    presence, selected = Counter(), Counter()
    for key, record in forecasts.items():
        presence[record.status] += 1
        selected.update(fields[i] for i in record.fields)
    check(presence.total() == len(grade), "denominator")
    return dict(methods=methods, pairs=pairs, without_leader=compare(trimmed, forecasts),
                selection=presence, fields=selected, checks=checks, improved=all(checks.values()),
                dropout_equals_local=len(grade))


def run(source, target):
    lock, forecasts, pairs = cap.freeze(source, target)
    ref.save(cap.LOCK, lock, False)
    grade = base.labels_from(target, forecasts[1])
    summary, mixed, trimmed = base.paired(grade, pairs)
    previous = json.loads(base.OUT.read_bytes())
    check(summary == previous["composition"] and
          Counter(grade.values()) == previous["cases"], "grade mismatch")
    result = {}
    for lag in ref.DELAYS:
        result[str(lag)] = evaluate(grade, mixed, trimmed, forecasts.pop(lag),
                                    previous["lag"][str(lag)])
        print("Verified", lag, flush=True)
    return dict(cases=Counter(grade.values()), composition=summary, lag=result,
                passed=all(v["improved"] for v in result.values()),
                independently_labeled_task_intervals=None, phase_accuracy=None,
                receipt_time=None)


if __name__ == "__main__":
    check(sys.argv[3:] in ([], ["--write"]), "reference target [--write]")
    ref.save(HERE / "score226b.json", run(Path(sys.argv[1]), Path(sys.argv[2])),
             bool(sys.argv[3:]))
