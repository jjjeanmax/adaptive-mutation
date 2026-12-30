"""Cross-check 372C with the weighted max-min formula and exact risk levels."""
from bisect import bisect_right
from collections import Counter, defaultdict
from math import fsum, isclose
from pathlib import Path
from random import Random
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ordered372 import require, collect, digest, raw


def load(name):
    return json.loads((HERE / name).read_bytes())


def same(a, b):
    require(isclose(a, b, rel_tol=1e-10, abs_tol=1e-12))


def check_levels(seal):
    cells = seal["training"]
    positives, events = map(sum, zip(*cells))
    base = (positives + 1) / (events + 2)
    last = max(i for i, (_, n) in enumerate(cells) if n)

    def mean(left, right):
        y, n = map(sum, zip(*cells[left:right+1]))
        pseudo = 32 * (right + 1 - left)
        return (y + base * pseudo) / (n + pseudo)

    require(len(seal["levels"]) == len(cells) == 32)
    for i, level in enumerate(seal["levels"]):
        k = min(i, last)
        same(level, max(min(mean(a, b) for b in range(k, last + 1))
                        for a in range(k + 1)))


def sensitivity(profiles):
    """Paired resampling of whole records, including those with no opportunities."""
    rng = Random(37203)
    out = []
    for _ in range(5000):
        sample = [v for group in profiles for v in rng.choices(group, k=len(group))]
        errors, sizes = zip(*sample)
        n = sum(sizes)
        require(n > 0)
        out.append(fsum(errors) / n)
    out.sort()
    return [out[124], out[4874]]


def audit():
    prior_table = load("seal372.json")["training"]
    y, n = map(sum, zip(*prior_table))
    base = (y + 1) / (n + 2)
    seal = load("seal372c.json")
    check_levels(seal)
    rows = collect(seal["training"], prior_table)
    require(len(rows) == seal["blocks"] == 216 and digest(rows) == seal["observations"])
    doc = load("results372c.json")
    require(doc["seal"] == seal)
    reported = doc["values"]
    reliability = defaultdict(Counter)
    samples = defaultdict(list)
    for (name, predictions), row in zip(rows, raw("r06"), strict=True):
        require(digest(row["run_id"]) == name)
        profile = row["profile"]
        times = [r["time_s"] for r in row["truth"]]
        total = {"all": [], "common": []}
        for t, lane, complete, loss, direct, p, hidden in predictions:
            at = t + .001
            if at >= row["observation_end_s"]:
                continue
            idx = bisect_right(times, at) - 1
            require(idx >= 0)
            event = int(lane == 1 and row["truth"][idx]["state"] == 2)
            for pop in total:
                if pop == "common" and loss is None:
                    continue
                total[pop].append((p-base)*(p+base-2*event))
                for label in ("all", profile):
                    reliability[pop+"/"+label][p, event] += 1
        for pop, errors in total.items():
            samples[pop, profile].append((fsum(errors), len(errors)))

    details = {}
    for key, counts in sorted(reliability.items()):
        r = reported[key+"/ordered"]
        size = sum(counts.values())
        require(size == r["n"] and r["absent"] == 0)
        require(sum(c*y for (_, y), c in counts.items()) == r["positive"])
        same(fsum(c*(p-y)**2 for (p, y), c in counts.items())/size, r["brier"])
        levels = [dict(p=p, n=counts[p, 0]+counts[p, 1], q2=counts[p, 1])
                  for p in sorted(set(p for p, _ in counts))]
        require(all(0 <= z["p"] < .1 for z in levels))
        errors = [z["n"] * z["p"] - z["q2"] for z in levels]
        same(abs(fsum(errors))/size, r["ece"])
        pop, profile = key.split("/")
        groups = [v for (part, lab), v in sorted(samples.items())
                  if part == pop and profile in ("all", lab)]
        require(all(len(group) == 72 for group in groups))
        delta = fsum(x for group in groups for x, _ in group) / size
        same(delta, r["brier"]-reported[key+"/prior"]["brier"])
        details[key] = dict(levels=levels, mean=r["prediction"]/size,
                            observed=r["positive"]/size, brier_difference=delta,
                            level_error=fsum(map(abs, errors))/size,
                            resampled_025_975=sensitivity(groups),
                            no_opportunity=sum(n == 0 for group in groups for _, n in group))
    require(len(details) == 8)
    return details


if __name__ == "__main__":
    result = audit()
    path = HERE / "reliability372.json"
    if sys.argv[1:] == ["--write"]:
        with path.open("x", encoding="utf-8", newline="\n") as out:
            json.dump(result, out, sort_keys=True, indent=2)
            out.write("\n")
    else:
        require(sys.argv[1:] == [] and result == load(path.name))
    print("372C verified. All 32 levels, 216 records and eight paired comparisons.")
