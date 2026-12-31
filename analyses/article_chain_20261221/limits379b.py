"""Post-plan ceilings and independent checks. No live observations or timers."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify379b as v
from score379b import partition, old, candidates, CELLS


def audit():
    public = json.loads((HERE / "results379.json").read_text("utf8"))
    again = json.loads((HERE / "audit379.json").read_text("utf8"))
    assert len(again["groups"]) == len(public) == 2
    for first, second in zip(public, again["groups"], strict=True):
        assert first["selection"] == second["selection"]
        assert first["start_pairs"] == second["start_pairs"]
        assert first["ends"] == second["original_ER"]["n"]
        assert len(second["matches_primary"]) >= 8 and all(second["matches_primary"].values())
    ref = v.verify(partition)
    measured = json.loads((HERE / "results379b.json").read_text("utf8"))
    for e, scores in ref["random_cases"].items():
        for name, tag in (("chosen", "adaptive"), ("fixed", "fixed"), ("naive", "naive")):
            if name == "naive" and e == "0":
                continue
            row = measured["groups"][f"{e}/all/{tag}"]
            for field in ("row", "row_excluded", "pairs", "kind", "kind_excluded",
                          "ambiguous_kind", "alternating"):
                assert scores[name+"_"+field] == row[field]
        assert scores["objective"] == measured["groups"][f"{e}/all/adaptive"]["objective"]
        assert scores["gains"] == measured["paired"][f"{e}/fixed/objective"]["win"]
        traces = [v.trace(lines, -6, 6) for lines, _, _ in old()]
        expected = max(candidates(), key=lambda c: sum(v.objective(t, c, int(e)) for t in traces))
        assert measured["fixed"][int(e)] == [list(pair) for pair in expected]
    return measured


def ceiling(measured, noise):
    """Given only a reading, no label, and the same closed comparison.

    A pair = latent v and reading m, |v-m| <= noise. One answer per group
    of indistinguishable pairs. Exclusions here apply to the two mechanisms.
    """
    totals = Counter()
    grouped = Counter()
    for lines, labels in v.examples():
        trace = v.trace(lines, -6, 6)
        c = partition(lines, *v.DOMAIN, noise)
        naive = partition(lines, *v.DOMAIN, 0)
        ref = list(v.partitions(*v.DOMAIN))
        def evaluate(cells):
            row = Counter()
            for a, b in cells:
                label_counts = Counter(labels[win] for x, win in trace.items()
                                       for m in range(a, b+1) if abs(x-m) <= noise)
                total = sum(label_counts.values())
                row["pairs"] += total
                row["unique"] += total * (len(label_counts) == 1)
                row["plurality"] += max(label_counts.values())
                row["guaranteed"] += total*(len(v.possible(trace, (a, b), noise)) == 1)
            return row
        fine = tuple((x, x) for x in trace)
        for tag, cells in (("raw", fine), ("chosen", c), ("fixed", CELLS)):
            stats = evaluate(cells)
            totals.update({tag+"_"+k: val for k, val in stats.items()})
            if len(lines) == 8:
                grouped.update({tag+"_"+k: val for k, val in stats.items()})
        # Optimistic bound if all current operand types were known at setup.
        options = [evaluate(cells) for cells in ref]
        totals["type_at_setup"] += max(it["unique"] for it in options)
        totals["weighted_guarantee"] += max(it["guaranteed"] for it in options)
        for x, win in trace.items():
            for m in trace:
                if abs(x-m) > noise:
                    continue
                target = labels[win]
                totals["n"+str(target)] += 1
                for name, cells, pad in (("raw", fine, noise), ("chosen", c, noise),
                                         ("fixed", CELLS, noise), ("naive", naive, 0)):
                    cell = next(cell for cell in cells if cell[0] <= m <= cell[1])
                    support = {labels[i] for i in v.possible(trace, cell, pad)}
                    totals[name+"_exact"+str(target)] += int(support == {target})
                    totals[name+"_excluded"+str(target)] += int(target not in support)
    for tag, actual in (("chosen", "adaptive"), ("fixed", "fixed")):
        row = measured["groups"][f"{noise}/all/{actual}"]
        assert row["kind"] == totals[tag+"_unique"]
        assert row["row"] == totals[tag+"_guaranteed"]
        assert row["pairs"] == totals[tag+"_pairs"]
        assert row["kind"] == totals[tag+"_exact1"] + totals[tag+"_exact2"]
    assert totals["raw_unique"] >= totals["type_at_setup"] >= totals["chosen_unique"]
    return dict(all=totals, eight=grouped)


if __name__ == "__main__":
    data = audit()
    bounds = [ceiling(data, n) for n in (0, 1)]
    path = HERE / "limits379b.json"
    if sys.argv[1:] == ["--write"]:
        with path.open("x", encoding="utf-8", newline="\n") as out:
            json.dump(bounds, out, sort_keys=True, indent=2)
            out.write("\n")
    else:
        assert bounds == json.loads(path.read_text(encoding="utf-8"))
    for item in bounds:
        print(dict(item["all"]))
