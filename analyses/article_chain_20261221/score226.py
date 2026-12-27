"""Join the verdicts only after checking the prediction and pair seals."""
from collections import Counter
import json
from pathlib import Path
import sys

import capture226 as capture
import score217b as base
from capture217b import HERE, check, save
from phase_case_receiver import adjusted
from phase_case_resolution import BOTH


def validate_baseline(outcome, previous):
    check(outcome["tables"] == previous["tables"], "baseline population or answers")
    a, b = outcome["risk"], previous["risk"]
    for k in ("brier", "macro_brier", "ece", "forced_correct", "orgs", "n"):
        check(abs(a[k] - b[k]) < 1e-12, "risk changed: " + k)


def pair_counts(mixed, forecasts, col):
    masks = Counter()
    forced = Counter()
    rows = {verdict:Counter() for verdict in ("TP", "BP")}
    for a, b in mixed:
        yes, no = forecasts[a][col], forecasts[b][col]
        for tag, outcome in (("stable", masks), ("forced", forced)):
            x, y = base.decision(yes, tag), base.decision(no, tag)
            if tag == "stable":
                rows["TP"][base.CODES[x]] += 1
                rows["BP"][base.CODES[y]] += 1
            if (x, y) == (2, 1):
                outcome["correct"] += 1
            elif (x, y) == (1, 2):
                outcome["reverse"] += 1
            elif 3 in (x, y):
                outcome["uncertain"] += 1
            else:
                outcome["same"] += 1
    n = len(mixed)
    check(masks.total() == forced.total() == n, "pair denominator")
    passed = {g:n > 0 and 5 * row[g] >= 4 * n and
              20 * row[base.CODES[3 - base.CLASSES[g]]] <= n for g, row in rows.items()}
    return dict(stable=masks, forced=forced, tables=rows, passed=passed)


def bounds(mixed, forecasts, contexts):
    """Necessary pairwise separation, *not* an achievable score."""
    n = len(mixed)
    counts = Counter()
    for a, b in mixed:
        u, v = forecasts[a], forecasts[b]
        left, right = contexts[a], contexts[b]
        detail = left[0] != right[0]
        all_fields = left[1] != right[1]
        local = u.local_counts != v.local_counts
        exact = u.matched_counts != v.matched_counts
        check(not detail or all_fields, "non-nested context")
        counts.update(dict(five_fields=detail, expanded=all_fields,
                           local=local, local_or_detail=local or detail,
                           local_or_expanded=local or all_fields,
                           local_or_matched=local or exact,
                           direct_input=local or exact or detail,
                           added_when_local_same=detail and not local,
                           detailed_probability=u.detailed.hits * v.detailed.total !=
                                                  v.detailed.hits * u.detailed.total))
        for i, name in enumerate(capture.DETAIL):
            def projection(view):
                return {(signal, values[i]) for signal, values in view[0]}
            counts[name] += projection(left) != projection(right)
    necessary = (4 * n + 4) // 5 - n // 20
    return dict(n=n, needed=necessary, different=counts,
                not_ruled_out={k:bool(n and v >= necessary) for k, v in counts.items()})


def audit(grade, mixed, trimmed, forecasts, contexts, previous):
    methods = {key:base.performance(grade, forecasts, i)
               for i, key in enumerate(("local", "detailed"))}
    validate_baseline(methods["local"], previous["methods"]["local"])
    paired = {}
    for key, group in (("all", mixed), ("without_leader", trimmed)):
        paired[key] = dict(bounds=bounds(group, forecasts, contexts),
                           local=pair_counts(group, forecasts, 0),
                           detailed=pair_counts(group, forecasts, 1))
    first = paired["all"]
    for tag in ("forced", "stable"):
        check(first["local"][tag] == previous["pairs"]["results"]["local"][tag],
              "different control pairs")
    x, y = (methods[k] for k in ("local", "detailed"))
    strict = [first[name]["stable"] for name in ("local", "detailed")]
    checks = {k:y["risk"][k] < x["risk"][k] for k in ("brier", "macro_brier", "ece")}
    checks["more_correct_pairs"] = strict[1]["correct"] > strict[0]["correct"]
    checks["no_extra_reverse"] = strict[1]["reverse"] <= strict[0]["reverse"]
    for g, bit in base.CLASSES.items():
        old, new = (v["tables"]["stable"][g] for v in (x, y))
        bad = base.CODES[3 - bit]
        checks["no_loss_" + g] = new[g] >= old[g]
        checks["no_more_exclusions_" + g] = new[bad] <= old[bad]
    changes = {g:Counter() for g in ("TP", "BP", "FP", "unknown")}
    for k, g in grade.items():
        row = forecasts[k]
        a, b = row.local, row.detailed
        missing = adjusted(row.local, row.local_counts, (0, 0), complete=False)
        stats = changes[g]
        stats.update(dict(n=1, narrower=row.matched_counts != row.local_counts,
                          new_cell=not row.matched_counts[1] and bool(row.local_counts[1]),
                          support=bool(row.matched_counts[1]),
                          changed_prediction=a.stable != b.stable,
                          missing_unknown=missing.stable == BOTH))
        if g in base.CLASSES:
            bit = base.CLASSES[g]
            stats.update(dict(improved=a.stable != bit and b.stable == bit,
                              lost=a.stable == bit and b.stable != bit,
                              extra_exclusion=a.stable != 3-bit and b.stable == 3-bit,
                              repaired=a.stable == 3-bit and b.stable != 3-bit))
    return dict(methods=methods, pairs=paired, checks=checks, changes=changes,
                improved=all(checks.values()))


def run(source, target):
    lock, forecasts, pairs, contexts = capture.freeze(source, target)
    save(capture.LOCK, lock, False)
    grade = base.labels_from(target, forecasts[1])
    previous = json.loads(base.OUT.read_bytes())
    summary, mixed, trimmed = base.paired(grade, pairs)
    check(summary == previous["composition"] and
          Counter(grade.values()) == previous["cases"], "grade mismatch")
    result = {}
    for lag in capture.ref.DELAYS:
        result[str(lag)] = audit(grade, mixed, trimmed, forecasts.pop(lag),
                                 contexts, previous["lag"][str(lag)])
        print("Verified", lag, flush=True)
    return dict(cases=Counter(grade.values()), composition=summary, lag=result,
                passed=all(v["improved"] for v in result.values()),
                independently_labeled_task_intervals=None, phase_accuracy=None,
                receipt_time=None)


if __name__ == "__main__":
    check(sys.argv[3:] in ([], ["--write"]), "reference target [--write]")
    save(HERE / "score226.json", run(Path(sys.argv[1]), Path(sys.argv[2])),
         bool(sys.argv[3:]))
