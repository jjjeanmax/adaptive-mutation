"""Retrospective limits from the frozen GUIDE TEST histograms. No raw records or I/O to the network."""
from fractions import Fraction
from hashlib import sha256
import json
from math import fsum
from pathlib import Path


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "soc65" / "aggregate.json"
DIGEST = "809f1ceef9560b1e9cf6e1ac1fd641601afcf5a81264e7c4da19c490a3f59a3d"
SPLITS = ("all", "Public", "Private")
LEVELS = ("category", "detector_title", "evidence")


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def histogram(score, tp, bp):
    """Refine the two outside bins using the inclusive 1/20 and 19/20 cuts."""
    rows = score["bins"]
    check(len(rows) == 10 and score["n"] == tp + bp > 0, "Invalid score shape")
    cells = [(r["tp"], r["n"] - r["tp"]) for r in rows]
    check(tuple(map(sum, zip(*cells))) == (tp, bp), "Grade totals disagree")
    hard = score["hard"]
    check(tuple(map(sum, zip(*cells[5:]))) ==
          (hard.get("true_positive", 0), hard.get("false_positive", 0)), "Half cut")
    check(tuple(map(sum, zip(*cells[:5]))) ==
          (hard.get("false_negative", 0), hard.get("true_negative", 0)), "Half cut")
    ece = fsum(abs(r["sum_p"] - r["tp"]) for r in rows) / score["n"]
    check(abs(ece - score["ece10"]) <= 1e-12, "Unexpected ECE10")
    sel = score["selective"]
    low = tuple(sel.get(g + "_as_bp", 0) for g in ("tp", "bp"))
    high = tuple(sel.get(g + "_as_tp", 0) for g in ("tp", "bp"))
    middle = tuple(sel.get(g + "_as_both", 0) for g in ("tp", "bp"))
    below = tuple(a-b for a, b in zip(cells[0], low))
    above = tuple(a-b for a, b in zip(cells[-1], high))
    refined = [low, below, *cells[1:9], above, high]
    check(all(type(n) is int and n >= 0 for cell in refined for n in cell), "Bad tail")
    check(tuple(map(sum, zip(*refined[1:-1]))) == middle, "Middle totals disagree")
    return refined


def one_tail(cells, direction, budget):
    """Max correct under a limit on opposite-class errors, allowing best within-bin order."""
    check(direction in (0, 1) and budget >= 0, "Bad tail parameters")
    indices = range(len(cells))
    good = errors = 0
    for i in reversed(indices) if direction == 0 else indices:
        right, wrong = cells[i][direction], cells[i][1-direction]
        if errors + wrong > budget:
            return dict(boundary=i, before=good, errors_before=errors,
                        upper=good + right, errors_with_whole_bin=errors + wrong)
        good += right
        errors += wrong
    return dict(boundary=None, before=good, errors_before=errors,
                upper=good, errors_with_whole_bin=errors)


def ordered_pairs(cells, g, c, max_missed_tp, max_missed_bp):
    """The two families of forced strict TP>BP pairs overlap on the correct singletons."""
    tp, bp = map(sum, zip(*cells))
    lower = sum(a * sum(y for _, y in cells[:i]) for i, (a, _) in enumerate(cells))
    upper = lower + sum(a*b for a, b in cells)
    needed = g*(bp-max_missed_bp) + c*(tp-max_missed_tp) - g*c
    return dict(total=tp*bp, lower=lower, upper=upper, required=needed)


def calibration_floor(cells):
    """Minimum weighted absolute calibration gap on FIXED original score groups."""
    nonempty = [(a, a+b) for a, b in cells if a+b]
    # A monotone block can be moved to a weighted median of observed fractions.
    levels = sorted({Fraction(a, n) for a, n in nonempty})
    check(levels, "Empty input")
    costs = [Fraction()] * len(levels)
    for a, n in nonempty:
        best = costs[0]
        for j, p in enumerate(levels):
            best = min(best, costs[j])
            costs[j] = best + abs(n*p-a)
    return min(costs) / sum(n for _, n in nonempty)


def limits(cells):
    tp, bp = map(sum, zip(*cells))
    check(tp > 0 and bp > 0, "Both grades required")
    g, c = (4*tp+4)//5, (4*bp+4)//5
    e_tp, e_bp = tp//20, bp//20
    positive = one_tail(cells, 0, e_bp)
    negative = one_tail(cells, 1, e_tp)
    pairs = ordered_pairs(cells, g, c, e_tp, e_bp)
    gap = calibration_floor(cells)
    return {
        "TP": dict(n=tp, required=g, other_error_budget=e_bp, **positive),
        "BP": dict(n=bp, required=c, other_error_budget=e_tp, **negative),
        "strict_pairs": pairs,
        "fixed_bin_gap_min": [gap.numerator, gap.denominator],
        "ruled_out": (positive["upper"] < g or negative["upper"] < c
                       or pairs["upper"] < pairs["required"]),
    }


def calculate():
    data = json.loads(SOURCE.read_bytes())
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    check(sha256(raw).hexdigest() == DIGEST, "Different aggregate revision")
    out = {}
    for split in SPLITS:
        block = data[split]
        base = block["category"]["baseline"]
        tp, bp = (block["category"]["bounds"][g] for g in ("tp", "bp"))
        profiles = {"baseline": base}
        for level in LEVELS:
            item = block[level]
            check(item["baseline"] == base, "Different baseline")
            check((item["bounds"]["tp"], item["bounds"]["bp"]) == (tp, bp), "Different sample")
            profiles[level] = item["profile"]
        out[split] = {k: limits(histogram(score, tp, bp)) for k, score in profiles.items()}
    return out


if __name__ == "__main__":
    result = calculate()
    check(result == json.loads((HERE / "bounds.json").read_bytes()), "Saved results differ")
    for split, block in result.items():
        for key, row in block.items():
            print(split, key, "TP and BP limits", row["TP"]["upper"], row["BP"]["upper"],
                  "ordered pairs limit", row["strict_pairs"]["upper"],
                  "fixed-bin gap minimum", f'{float(Fraction(*row["fixed_bin_gap_min"])):.8f}',
                  "ruled out", row["ruled_out"])
