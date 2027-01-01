"""Aggregate-only regression checks for 447E. No source logs required."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify445 import check, load


def main():
    doc = load("results447e")
    meta = doc["seal"]
    check(meta == load("seal447e"))
    check((meta["training"], meta["partial"], meta["blocks"]) == (37936, 974, 324))
    a = doc["metrics"]
    keys = ("n", "h", "e")
    methods = meta["methods"]
    check(methods == ["bound", "visible", "blind", "exact", "returns", "support"])
    baseline = load("results447d")["metrics"]["joint"]
    control = load("results444d")
    mode = control["seal"]["methods"].index("mode")
    for group, n, gaps, change, sources in (
        ("validation", 29190, 910, 459, ("r04", "r05")),
        ("test", 202466, 6227, 3005, ("r04", "r05", "r06")),
    ):
        total = a[group]
        parts = {s: a[group+"_"+s] for s in sources}
        check(set(total) == set.union(*(set(p) for p in parts.values())))
        for tag, table in total.items():
            for m in methods:
                for k in keys:
                    check(table[m][k] == sum(p[tag][m][k] for p in parts.values() if tag in p))
            if group == "validation" and tag in baseline:
                check(all(table["bound"][k] == baseline[tag]["bound"][k] for k in keys))
        for source, data in [("total", total), *parts.items()]:
            for tag, table in data.items():
                check(set(table) == set(methods))
                for m, r in table.items():
                    check(set(r) == set(keys) and min(r.values()) >= 0)
                    check(r["h"]+r["e"] <= r["n"] == table["bound"]["n"])
                    if not tag.startswith("gap"):
                        label = "gap" if tag == "all" else "gap_"+tag
                        for k in keys:
                            rest = lambda name: (table[name][k] -
                                                 (data[label][name][k] if label in data else 0))
                            check(rest(m) == rest("bound"))
                check(table["support"]["h"] <= table["returns"]["h"])
                check(table["support"]["e"] <= table["returns"]["e"])
                if group == "test" and tag.startswith("gap") and "change" not in tag:
                    for case, m in (("full", "visible"), ("all_hidden", "blind")):
                        r = control["groups"][source][case][tag]
                        check(table[m] == dict(n=r["n"], h=r["h"][mode], e=r["e"][mode]))
            for tag, prefix in (("all", ""), ("gap", "gap_"), ("change", "change_"),
                                ("gap_change", "gap_change_")):
                for m in methods:
                    for k in keys:
                        check(data.get(tag, {}).get(m, {}).get(k, 0) == sum(
                            data.get(prefix+"q"+str(i), {}).get(m, {}).get(k, 0)
                            for i in range(6)))
        for tag, count in (("all", n), ("gap", gaps), ("change", change)):
            check(total[tag]["bound"]["n"] == count)
    print("447e verified. Baselines 444d/447d, seals, phases and splits agree.")


if __name__ == "__main__":
    main()
