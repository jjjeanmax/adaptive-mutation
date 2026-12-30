"""Exhaustive integer comparison for 374B. No phase labels or timing data."""
from itertools import combinations_with_replacement, product
import json
from pathlib import Path
import sys

LAB = Path(__file__).resolve().parents[2] / "experiments" / "article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
from workflow_phase_review.task_version_effect import coefficients


def _value(reads, weights, data):
    return sum(data[index] * weight for index, weight in zip(reads, weights, strict=True))


def _status(deltas):
    if deltas == {0}:
        return "absent"
    return "unknown" if 0 in deltas else "present"


def _check(target):
    # Each commit has the same original value. Change only the selected version.
    before = {1: 17, 2: 17, 3: 17}
    after = {**before, target: 18}
    entries = tuple((index, f"v{index}") for index in before)
    intervals = tuple(combinations_with_replacement(before, 2))
    out = dict(cases=0, infeasible_rejected=0, feasible=0, history_checks=0,
               exact_unique=0, marginal_unique=0, narrower_sets=0,
               gained_present=0, gained_absent=0, examples={})
    for spans in product(intervals, repeat=3):
        options = [range(lo, hi + 1) for lo, hi in spans]
        ordered = [r for r in product(*options) if r[0] <= r[1] <= r[2]]
        # Give the baseline all three exact projections, including order tightening.
        projected = [sorted({r[i] for r in ordered}) for i in range(3)]
        independent = list(product(*projected))
        for weights in product((-1, 0, 1), repeat=3):
            out["cases"] += 1
            try:
                got = coefficients(entries, f"v{target}", spans, weights)
            except ValueError:
                if ordered:
                    raise
                out["infeasible_rejected"] += 1
                continue
            if not ordered:
                raise AssertionError(("accepted impossible order", spans, weights))
            out["feasible"] += 1
            out["history_checks"] += len(ordered)
            delta = {r: _value(r, weights, after) - _value(r, weights, before)
                     for r in independent}
            actual = {delta[r] for r in ordered}
            marginal = set(delta.values())
            if got != tuple(sorted(actual)) or not actual <= marginal:
                raise AssertionError((target, spans, weights, got, actual, marginal))
            exact_status, baseline = _status(actual), _status(marginal)
            out["exact_unique"] += int(exact_status != "unknown")
            out["marginal_unique"] += int(baseline != "unknown")
            out["narrower_sets"] += int(actual != marginal)
            if exact_status != baseline:
                if baseline != "unknown":
                    raise AssertionError(("unsafe projection", target, spans, weights))
                out["gained_" + exact_status] += 1
                if exact_status not in out["examples"]:
                    witness = next(r for r in independent if delta[r] not in actual)
                    out["examples"][exact_status] = dict(
                        spans=spans, weights=weights, exact=sorted(actual),
                        marginal=sorted(marginal), impossible_history=witness,
                        impossible_delta=delta[witness])
    return out


def exhaustive():
    """Keep the middle version separate from the two boundary controls."""
    return {f"v{target}": _check(target) for target in (1, 2, 3)}


if __name__ == "__main__":
    print(json.dumps(exhaustive(), sort_keys=True))
