"""Cross-series checks of timing and matched controls on aggregate files."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify389 import check, load


def original_row(table, prefix, step):
    head, sep, tail = prefix.partition("/either")
    suffix = "/simple" if step == "first" else "/refresh"
    if sep and "/" not in head:
        # 389 recorded these strata only separately for each workload.
        a,b = (table[head + "/" + load_id + sep + tail + suffix] for load_id in ("0","4096"))
        return {key:a[key]+b[key] for key in a}
    return table[prefix + suffix]


def verify():
    ref = load("results389")
    doc = load("results389b")
    check(doc["seal"] == load("seal389b") and doc["seal"]["rows"] == 7680)
    rows, pairs = doc["rows"], doc["pairs"]
    for k, v in rows.items():
        check(v["n"] == v["correct"] + v["excluded"] + v["unknown"], k)
        check(0 <= v["strict"] <= v["dispatch"] <= v["own"] <= v["correct"], k)
        check(v["strict"] <= v["possible"] <= v["n"], k)
        prefix, method, step = k.rsplit("/", 2)
        original = original_row(ref["rows"], prefix, step)
        for field in ("correct","n","excluded","unknown"):
            check(v[field] == original[field], k, field)
    for k, v in pairs.items():
        group, method, step = k.rsplit("/", 2)
        a,b = [rows[f"{group}/{goal}/{method}/{step}"] for goal in (1, 2)]
        check(v["n"] == a["n"] == b["n"], k)
        for col, field in (("correct","both"), ("strict","strict"), ("dispatch","dispatch")):
            check(max(0,a[col]+b[col]-v["n"]) <= v[field] <= min(a[col],b[col]), k, col)
        original = original_row(ref["pairs"], group, step)
        check(original["both"] == v["both"], k)
    for method in ("before_get", "at_change", "prepared"):
        for step in ("first", "last"):
            sub = [f"{rev}/{work}/{kind}" for rev in ("stable","revised","late")
                   for work in ("0","4096") for kind in ("fixed","either")]
            for table, unit in [(pairs,""),(rows,"1/"),(rows,"2/")]:
                tail = "/"+unit+method+"/"+step
                for field, value in table["total"+tail].items():
                    check(sum(table[g+tail][field] for g in sub) == value, tail, field)
    for key, v in doc["time_ns"].items():
        check(v["n"] == 1280 and v["p05"] <= v["median"] <= v["p95"], key)
    print("389B vs 389",len(rows),"rows",len(pairs),"pairs",len(doc["time_ns"]),"time groups")


if __name__ == "__main__":
    verify()
