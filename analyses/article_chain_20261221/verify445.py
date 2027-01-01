"""Independent arithmetic and cross-run checks on published aggregates only."""
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent
SOURCES = ("r04", "r05", "r06")


def load(name):
    return json.loads((HERE / (name + ".json")).read_text(encoding="utf-8"))


def check(ok, *info):
    if not ok:
        raise ValueError(info)


def check_bounds(row):
    lo, hi = row["n"]
    check(lo == hi, row)
    n = lo
    check(0 <= row["available"][0] <= row["available"][1] <= n, row)
    for mode in ("bound", "union"):
        h, e = row[mode], row["miss_" + mode]
        check(0 <= h[0] <= h[1] <= row["available"][1], row)
        check(0 <= e[0] <= e[1] <= row["available"][1], row)
        check(h[0] + e[1] <= n and h[1] + e[0] <= n, row)
        check(row["margin_" + mode] == [5*x - 4*n for x in h], row)
        check(row["safety_" + mode] == [n - 20*x for x in e[::-1]], row)


def check_ceiling(c):
    n = c["n"]
    check(n == 2*c["pairs"] and c["changed"] == 0, c)
    check(c["pairs"] == c.get("pair_0", 0) + c["pair_2"], c)
    check(c["distinct"] == 2*c["pair_2"], c)
    check(c["need"] == n - n//5 and c["limit"] == n//20, c)
    for key, v in c.items():
        if not isinstance(v, dict):
            continue
        prefix = {"order": "", "timing": "timed_"}.get(key, key + "_")
        d = c[prefix + "distinct"]
        check(v["different"] == d and 0 <= d <= 2*c[prefix + "pairs"] <= n, c)
        check(d % 2 == 0 and d <= c["distinct"], c)
        check(v["best_min"] == n - d//2, c)
        check(v["safe_upper"] == n - d + min(d//2, n//20), c)
        check(v["need_confirmed"] == max(0, d - n//5 - n//20), c)


def verify(suffix, base):
    d = load("results445" + suffix)
    seal = load("seal445" + suffix)
    check(d["seal"] == seal, "seal", suffix)
    check((seal["blocks"], seal["training"], seal["partial"], seal["all"],
           seal["with_tail"]) == (276, 37936, 974, 204786, 204889), suffix)
    groups = d["groups"]
    check(set(groups) == set(d["gaps"]) == set(d["ceilings"]) == {*SOURCES, "total"})
    for src, methods in groups.items():
        check(set(methods) == set(seal["methods"]), src)
        check(methods["reference"] == base[src], "442d", src)
        check_ceiling(d["ceilings"][src])
        for method, buckets in methods.items():
            check(buckets.keys() == base[src].keys(), src, method)
            check(sum(buckets[f"q{i}"]["n"][0] for i in range(6)) == buckets["all"]["n"][0])
            check(buckets["unresolved"]["n"][0] == d["ceilings"][src]["n"])
            for key, row in buckets.items():
                check(row["n"] == base[src][key]["n"], src, key)
                check_bounds(row)
                if src == "total":
                    for metric, pair in row.items():
                        expected = [sum(groups[s][method][key][metric][i] for s in SOURCES)
                                    for i in range(2)]
                        check(pair == expected, method, key, metric)
        gaps = d["gaps"][src]
        check(sum(gaps[f"gap_q{i}"]["n"] for i in range(6)) == gaps["gap"]["n"])
        for key, row in gaps.items():
            for metric, count in row.items():
                check(0 <= count <= row["n"], src, key, metric)
                if metric.endswith("_h"):
                    check(count + row[metric[:-1]+"e"] <= row["n"], src, key, metric)
                if src == "total":
                    check(count == sum(d["gaps"][s].get(key, {}).get(metric, 0)
                                       for s in SOURCES), key, metric)
    for metric, count in d["ceilings"]["total"].items():
        if isinstance(count, int) and metric not in ("need", "limit"):
            check(count == sum(d["ceilings"][s].get(metric, 0) for s in SOURCES), metric)
    return d


def main():
    base = load("results442d")
    a, b = [verify(x, base) for x in ("", "b")]
    for src in a["groups"]:
        for name in ("reference", "forecast", "backoff"):
            check(a["groups"][src][name] == b["groups"][src][name], src, name)
        for key, row in a["gaps"][src].items():
            other = b["gaps"][src][key]
            check(all(row[k] == other[k] for k in row.keys() & other.keys()), src, key)
        for k, v in a["ceilings"][src].items():
            check(v == b["ceilings"][src][k], src, k)
    r = b["groups"]["total"]["backoff"]
    check((r["unresolved"]["bound"], r["unresolved"]["miss_bound"]) ==
          ([1631, 1983], [1, 361]))
    check(r["first_q0"]["n"] == [809, 809] and r["first_q0"]["available"] == [0, 0])
    old = b["gaps"]["total"]["old_errors_q2"]
    check((old["n"], old["backoff_h"], old["backoff_e"]) == (15, 4, 0))
    print("445/445b OK: two seals, three archives, 442d baseline, "
          "bounds, missing histories, shared methods and collision limits")


if __name__ == "__main__":
    main()
