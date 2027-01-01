"""Arithmetic checks for the sealed 446 series. No private inputs needed."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify445 import SOURCES, check, check_bounds, load


def verify_archive(tag, ref):
    doc = load("results446" + tag)
    check(doc["seal"] == load("seal446" + tag), tag)
    seal = doc["seal"]
    check((seal["blocks"],seal["training"],seal["partial"]) == (276,37936,974))
    archive = doc["archive"]
    check(set(archive) == {"total",*SOURCES})
    for src, table in archive.items():
        check(table["backoff"] == ref[src]["backoff"], tag, src)
        check(set(table) == set(archive["total"]))
        if tag != "b":
            check(set(table) == set(seal["methods"]))
        for method, groups in table.items():
            check(groups.keys() == ref[src]["backoff"].keys())
            for key, row in groups.items():
                check_bounds(row)
                check(row["n"] == table["backoff"][key]["n"])
                if src == "total":
                    for field, interval in row.items():
                        check(interval == [sum(archive[s][method][key][field][i] for s in SOURCES)
                                           for i in (0,1)], tag, method, key, field)
    return doc


def verify_cuts(doc):
    cuts = doc["cuts"]
    check(set(cuts) == {*SOURCES,"total"})
    fixed = dict(gap=6227,disputed=2320,disputed_pairs=1160,disputed_route=336,
                 different=1736,different_pairs=868)
    for k,n in fixed.items():
        check(cuts["total"][k]["n"] == n)
    for src, groups in cuts.items():
        for key,row in groups.items():
            for field,value in row.items():
                check(0 <= value <= row["n"], src, key, field)
                if src == "total":
                    check(sum(cuts[s].get(key,{}).get(field,0) for s in SOURCES) == value, key,field)
                if key in ("gap","different","disputed"):
                    parts = sum(groups.get(f"{key}_q{i}",{}).get(field,0) for i in range(6))
                    if key != "disputed" or field == "n":
                        check(parts == value,key,field)
                    elif field.endswith("_h"):
                        check(parts <= value,key,field)
                    else:
                        check(parts >= value,key,field)
        for method,table in doc["archive"][src].items():
            row = groups["disputed"]
            check(row[method+"_h"] == table["unresolved"]["bound"][0])
            check(row[method+"_e"] == table["unresolved"]["miss_bound"][1])


def verify_comparison(a,b,methods):
    for src,table in a["archive"].items():
        for method in methods:
            check(table[method] == b["archive"][src][method],src,method)
            if "cuts" in a:
                for k,r in a["cuts"][src].items():
                    other = b["cuts"][src][k]
                    for stat in ("n",method+"_h",method+"_e"):
                        check(r[stat] == other[stat],src,k,stat)


def verify_physical(b):
    groups = b["counts"]
    check(b["seal"]["pairs"] == groups["different"]+groups["disputed"]+groups["tail"] == 2030)
    for mode in b["seal"]["modes"]:
        t = b["timings"]["disputed"][mode]
        n = 8*groups["disputed"]
        check(t["before"]["n"] == t["equal"]["n"] == n)
        check(t["before"]["yes"] + t["equal"]["yes"] <= n)
        for label in ("overlap","submitted"):
            check(0 <= t[label]["yes"] <= t[label]["n"] == n//2)
        for data in b["disputed"]["total"][mode].values():
            r = data["all"]
            check(0 <= r["reserve"] <= r["strict"] <= r["local"] <= r["h"] <= r["unique"] <= r["n"] == n)
            check(r["local"] <= t["before"]["yes"])
            for field, value in r.items():
                check(value == sum(data[k][field] for k in ("first_sent","last_sent")))
                check(value == sum(data[f"q{i}"][field] for i in range(6)))
    r = b["disputed"]["total"]["handle"]["invariant"]
    check(r["pairs_same_distinct"]["n"] == 4*groups["same_distinct"])
    a = b["archive"]["total"]["batch"]["unresolved"]
    for field,key in (("h","bound"),("e","miss_bound"),("n","n")):
        check(a[key] == [r["worst"][field]]*2)
        check(4*r["worst"][field] == r["all"][field])


def main():
    ref = load("results445")["groups"]
    b,c,d,e = [verify_archive(tag,ref) for tag in "bcde"]
    verify_physical(b)
    for doc in (c,d,e):
        verify_cuts(doc)
    verify_comparison(b,c,["batch"])
    verify_comparison(c,d,["late"])
    verify_comparison(d,e,["late","relative","strong"])
    known = load("known446")
    check(known["seal"] == load("known446seal"))
    audit = load("known446audit")
    for src in audit:
        for k in ("h","e"):
            check(audit[src]["order"]["gap"][k] == known["groups"][src]["gap"]["backoff"][k])
    print("446 series verified. Fixed denominators, bounds, timing counts and shared controls agree.")


if __name__ == "__main__":
    main()
