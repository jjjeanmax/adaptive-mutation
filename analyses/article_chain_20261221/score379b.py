"""Prespecified study 379B. Artificial variables and observations only."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
from random import Random
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture377 import POLICY, ACCESS, plan
from fast377 import CELLS
from workflow_phase_review.task_choice_cells import (Attempt, Arguments, Grid, Sample, StagedChoice,
                                                    partition)
from workflow_phase_review.task_selection import winners

D = range(-6, 7)
SEED = 0x8B62D364B804039B


def fresh():
    rng = Random(SEED)
    for k in (4, 8):
        for _ in range(128):
            lines = tuple((rng.randint(-5, 5), rng.randint(-16, 16)) for i in range(k))
            labels = [1, 2]*(k//2)
            rng.shuffle(labels)
            yield lines, tuple(labels)


def old():
    for _, _, lines, args, z, _, role, change, pause, _ in plan():
        if role == 0 and change == "retain" and pause == 0:
            yield lines, tuple(2 if b in ACCESS else 1 for a, b in args), z


def candidates():
    for widths in product((2, 3), repeat=5):
        if sum(widths) == 13:
            p = -6
            spans = []
            for w in widths:
                spans.append((p, p+w-1))
                p += w
            yield tuple(spans)


def objective(lines, cells, err):
    # A reading counts only if it can belong to a single winning row.
    return sum(b-a+1 for a, b in cells if
               len(winners(lines, max(-6, a-err), min(6, b+err))) == 1)


def common(training, err):
    return max(candidates(), key=lambda c: sum(objective(lines, c, err)
                                                for lines, _, _ in training))


def arguments(labels):
    return Arguments(POLICY, tuple((72, 19 if t == 1 else 35) for t in labels))


def reference(lines):
    order = {}
    kinds = [1]*len(lines)
    for z in D:
        i = max(range(len(lines)), key=lambda j: lines[j][0]*z+lines[j][1])
        if i not in order.values():
            kinds[i] = 1 + len(set(order.values())) % 2
        order[z] = i
    return order, arguments(kinds)


def controls(training):
    counts = Counter()
    for lines, labels, z in training:
        ref, _ = reference(lines)
        actual = 1 << labels[ref[z]]
        args = arguments(labels)
        for tag, cells in (("cell377", CELLS), ("adaptive", partition(lines, -6, 6, 5, 2, 3, 0))):
            g = Grid(lines, cells, 0)
            mask = g.mechanisms(g.encode(z), args)
            assert mask & actual
            counts[tag] += int(mask == actual)
    assert len(training) == 192 and counts["cell377"] == 166
    return counts


def measure(grid, sensor, noise, order, args, alternating):
    stats = Counter()
    for m in D:
        j = sensor.encode(m)
        selected = grid.possible[j]
        mask = grid.mechanisms(j, args)
        alt = grid.mechanisms(j, alternating)
        stats["objective"] += int(selected.bit_count() == 1)
        for z in range(max(-6, m-noise), min(6, m+noise)+1):
            # Simulated ordering, never a wall-clock measurement.
            key = Attempt("local", "trial", 0, "worker")
            event = Sample(key, sensor, j, 3)
            staged = StagedChoice(key, grid, 1, 2)
            actual = staged.observe(key, grid, args, event, 4, unique=True)
            assert actual == (mask | 1 if sensor is grid else 63)
            row = 1 << order[z]
            truth = 4 if args.second_kind & row else 2
            alt_truth = 4 if alternating.second_kind & row else 2
            stats.update(pairs=1, row=selected == row, row_excluded=not bool(selected & row),
                         kind=mask == truth, kind_excluded=not bool(mask & truth),
                         ambiguous_kind=mask == 6, alternating=alt == alt_truth,
                         refused=actual == 63, role_singletons=actual.bit_count() == 1)
    return stats


def evaluate():
    training = list(old())
    fixed = [common(training, e) for e in (0, 1)]
    groups = defaultdict(Counter)
    paired = defaultdict(Counter)
    for lines, labels in fresh():
        order, alternating = reference(lines)
        args = arguments(labels)
        naive = Grid(lines, partition(lines, -6, 6, 5, 2, 3, 0), 0)
        for e in (0, 1):
            g = Grid(lines, partition(lines, -6, 6, 5, 2, 3, e), e)
            previous = Grid(lines, CELLS, e)
            common_grid = Grid(lines, fixed[e], e)
            variants = {"adaptive": (g, g), "fixed": (previous, previous),
                        "common": (common_grid, common_grid), "mismatch": (previous, g)}
            if e:
                variants["naive"] = (naive, naive)
                padded = Grid(lines, naive.cells, 1)
                variants["padded"] = (padded, padded)
            results = {}
            for name, (grid, sensor) in variants.items():
                c = measure(grid, sensor, e, order, args, alternating)
                results[name] = c
                if name not in ("naive", "mismatch"):
                    assert c["row"] == c["alternating"] and c["kind_excluded"] == 0
                    assert c["row_excluded"] == 0 and c["kind"] >= c["row"]
                assert c["kind"] + c["kind_excluded"] + c["ambiguous_kind"] == c["pairs"]
                for key in ("all", str(len(lines))):
                    groups[f"{e}/{key}/{name}"].update(c)
            for name in ("fixed", "common") if not e else ("fixed", "common", "padded"):
                for key in ("objective", "row", "kind"):
                    d = results["adaptive"][key] - results[name][key]
                    paired[f"{e}/{name}/{key}"]["win" if d>0 else "tie" if d==0 else "loss"] += 1
    return dict(seed=hex(SEED), fixed=fixed, old=controls(training),
                groups=dict(groups), paired=dict(paired))


def main():
    report = evaluate()
    dest = HERE / "results379b.json"
    if sys.argv[1:] == ["--write"]:
        with dest.open("x", encoding="utf-8", newline="\n") as out:
            json.dump(report, out, sort_keys=True, indent=2)
            out.write("\n")
    else:
        assert json.loads(dest.read_text(encoding="utf-8")) == json.loads(json.dumps(report))
    print(report["old"], report["fixed"])
    for k, v in report["groups"].items():
        if "/all/" in k:
            print(k, *(v[s] for s in ("pairs", "objective", "row", "kind", "kind_excluded", "refused")))
    print(report["paired"])


if __name__ == "__main__":
    main()
