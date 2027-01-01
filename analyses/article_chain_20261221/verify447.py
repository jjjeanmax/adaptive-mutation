"""Verify the archive bounds and the corrected dispatcher aggregates offline."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify445 import SOURCES, check, check_bounds, load
from verify446 import verify_comparison, verify_cuts


def verify_archive():
    doc = load("results447")
    seal = load("seal447")
    check(doc["seal"] == seal)
    check((seal["blocks"], seal["training"], seal["partial"]) == (276, 37936, 974))
    archive = doc["archive"]
    check(set(archive) == {"total", *SOURCES})
    for src, table in archive.items():
        check(set(table) == set(seal["methods"]), src)
        for arm, groups in table.items():
            check(groups.keys() == table["backoff"].keys(), src, arm)
            check(sum(groups[f"q{i}"]["n"][0] for i in range(6)) == groups["all"]["n"][0])
            for key, row in groups.items():
                check_bounds(row)
                check(row["n"] == table["backoff"][key]["n"], src, arm, key)
                if src == "total":
                    for metric, pair in row.items():
                        check(pair == [sum(archive[s][arm][key][metric][i] for s in SOURCES)
                                       for i in (0, 1)], arm, key, metric)
    check(archive["total"]["backoff"]["all"]["n"] == [204786]*2)
    verify_cuts(doc)
    verify_comparison(load("results446e"), doc, ["backoff", "late", "rare_change"])


def verify_dispatch():
    doc = load("results447d")
    seal = load("seal447d2")
    check(doc["seal"] == seal and seal["observations"] != load("seal447d")["observations"])
    check((seal["training"], seal["partial"], seal["blocks"]) == (37936, 974, 48))
    n = seal["operations"]
    check(n == 29190)
    modes = {"joint", "split", "single"}
    check(set(seal["modes"]) == modes)
    for section in ("counts", "metrics", "times_ns"):
        check(set(doc[section]) == modes)
    joint = doc["metrics"]["joint"]
    for mode, table in doc["metrics"].items():
        counts = doc["counts"][mode]
        pairs = counts.get("pairs", 0)
        check(pairs == (0 if mode == "single" else 11386))
        check(counts["steps"] + pairs == counts["before"] + counts["equal"] == n)
        check(0 <= counts["before"] <= n)
        partition = ["alone"]
        if pairs:
            partition += ["pair_first", "pair_second"]
            check(counts["both_before_dispatch"] == (pairs if mode == "joint" else 0))
            check(0 <= counts["second_before_first_read"] <= counts["second_before_end"] <= pairs)
            check(0 <= counts["worker_overlap"] <= pairs)
        else:
            check({"both", "matched", "pair_first", "pair_second"}.isdisjoint(table))
        timings = doc["times_ns"][mode]
        check(set(timings) == {"read_delta", "to_offer", "to_use", "use_before"})
        for key, t in timings.items():
            check(t["n"] == n and t["minimum"] <= t["median"] <= t["p95"] <= t["maximum"])
            check(key == "read_delta" or t["minimum"] >= 0)
        for key, group in table.items():
            check(set(group) == set(seal["methods"]), mode, key)
            for arm, row in group.items():
                check(row["n"] == group["base"]["n"])
                check(all(type(x) is int and x >= 0 for x in row.values()), mode, key, arm)
                check(row["reserve"] <= row["strict"] <= row["local"] <= row["h"]
                      <= row["n"] - row["e"], mode, key, arm)
                check(row["early"] <= row["h"])
                if key != "alone" or pairs:
                    check(row["n"] == joint[key][arm]["n"])
                    if arm in ("base", "bound", "hidden", "safe"):
                        for k in ("h", "e"):
                            check(row[k] == joint[key][arm][k], mode, key, arm, k)
        for arm, row in table["all"].items():
            check(row["n"] == n and row["local"] <= counts["before"])
            check(table["change"][arm]["n"] == 459 and table["routine"][arm]["n"] == 17799)
            if pairs:
                check(table["matched"][arm]["n"] == 1504)
                check(all(table[tag][arm]["n"] == pairs for tag in ("both", *partition[1:])))
                for k, v in table["both"][arm].items():
                    a, b = [table[tag][arm][k] for tag in partition[1:]]
                    if k == "e":  # An exclusion on either side suffices.
                        check(max(a, b) <= v <= min(pairs, a+b))
                    else:
                        check(max(0, a+b-pairs) <= v <= min(a, b))
                    check(table["matched"][arm][k] <= v)
            for k, v in row.items():
                check(v == sum(table[tag][arm][k] for tag in partition), mode, arm, k)
                check(v == table["r04"][arm][k] + table["r05"][arm][k], mode, arm, k)
                for prefix, total in (("", "all"), ("change_", "change")):
                    check(table[total][arm][k] == sum(table[f"{prefix}q{i}"][arm][k]
                                                      for i in range(6)), mode, arm, k, total)


if __name__ == "__main__":
    verify_archive()
    verify_dispatch()
    print("447 and corrected 447d2 verified. Seals, bounds, splits, timing and controls agree.")
