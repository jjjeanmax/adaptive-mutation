"""448 checks on public aggregates. No primary records or ML libraries needed."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify445 import SOURCES, check, check_bounds, load
from verify446 import verify_comparison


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
            # The per-lane adversary may use different permutations on the
            # two lanes. The joint bound must use one permutation per pair.
            v = table["unresolved"]
            q = groups["disputed_pairs"]
            check(row["n"] == v["n"][0] == 2*q["n"])
            check(2*q[method+"_h"] <= row[method+"_h"] <= v["bound"][0]
                  <= q["n"] + q[method+"_h"])
            check(q[method+"_e"] <= v["miss_bound"][1] <= row[method+"_e"]
                  <= 2*q[method+"_e"])
            check(q[method+"_h"] + q[method+"_e"] <= q["n"])


def archive(tag, previous, controls):
    d = load("results"+tag)
    verify_cuts(d)
    verify_comparison(previous, d, controls)
    seal = d["seal"]
    check(seal == load("seal"+tag))
    check((seal["blocks"],seal["training"],seal["partial"]) == (276,37936,974))
    check(seal["examples"]["paired"] == 116742)
    groups = d["archive"]
    check(set(groups) == {*SOURCES,"total"})
    for src, table in groups.items():
        check(set(table) == set(seal["methods"]))
        for mode, cells in table.items():
            check(cells.keys() == groups["total"]["paired"].keys())
            for key, row in cells.items():
                check_bounds(row)
                check(row["n"] == table["paired"][key]["n"])
                if src == "total":
                    for field, interval in row.items():
                        check(interval == [sum(groups[s][mode][key][field][i] for s in SOURCES)
                                           for i in (0,1)], tag, mode, key, field)
            check(cells["first_q0"]["available"] == [0,0])
    check(groups["total"]["paired"]["first_q0"]["n"] == [809,809])
    check(groups["total"]["paired"]["all"]["n"] == [204786,204786])
    check(groups["total"]["paired"]["routine"]["n"] == [134341,134341])
    check({k:v["n"] for k,v in d["mixed"].items()} == {"q0":52,"q2":4})
    for k,row in d["mixed"].items():
        for m in seal["methods"]:
            check(0 <= row[m+"_h"] <= row["n"]-row[m+"_e"] <= row["n"])
            if "mixed" in previous and m in controls:
                check(all(row[m+x] == previous["mixed"][k][m+x] for x in ("_h","_e")))
    if "position" in d:
        check(set(d["position"]) == set(seal["methods"][2:]))
        for m, n in d["position"].items():
            check(n.keys() <= {"ok","first","second","both"})
            check(sum(n.values()) == 1160 and min(n.values()) >= 0)
            check(1160-n["ok"] == d["cuts"]["total"]["disputed_pairs"][m+"_e"])
            if "position" in previous and m in controls:
                check(n == previous["position"][m])
    return d


def routine(d):
    r = load("routine448")
    check(len(r["trials"]) == 9 and set(r["trials"].values()) == {24})
    check(r["receipts"] == 8*sum(r["trials"].values()) == 1728)
    for groups, methods in ((r["groups"],("own","paired","both","mass")),
                             (d["ordinary"],d["seal"]["methods"][2:])):
        check(groups.keys() == r["trials"].keys())
        for tag, table in groups.items():
            check(table["first_open"]["n"] == 24 and table["read"]["n"] == 96)
            for name, row in table.items():
                check(row["n"] == r["groups"][tag][name]["n"])
                for m in methods:
                    for side in ("bound","union"):
                        k = side+"_"+m
                        check(0 <= row[k+"_h"] <= row["n"]-row[k+"_e"] <= row["n"])
                        if m == "paired":
                            for end in ("_h","_e"):
                                check(row[k+end] == r["groups"][tag][name][k+end])
                    check(row["union_"+m+"_e"] <= row["bound_"+m+"_e"])
                    check(row["union_"+m+"_h"] <= row["bound_"+m+"_h"])


def specific(a,b,c):
    # The joint minima for guard are not the sum of the two lane minima.
    check(b["archive"]["total"]["guard"]["unresolved"]["bound"][0] == 1675)
    check(b["cuts"]["total"]["disputed"]["guard_h"] == 1647)
    for d,mode,h,e,hpair,epair in (
            (a,"paired",2185,135,1025,135), (b,"carry",2185,94,1025,94),
            (b,"all_close",2051,66,892,66), (c,"aug_carry",2163,106,1003,106),
            (c,"aug_close",2042,36,882,36)):
        pair = d["cuts"]["total"]["disputed_pairs"]
        cell = d["archive"]["total"][mode]["unresolved"]
        check((cell["bound"][0],cell["miss_bound"][1]) == (h,e))
        check((pair[mode+"_h"],pair[mode+"_e"]) == (hpair,epair))
    for src in SOURCES:
        for mode in ("paired","carry","aug_carry"):
            t = c["archive"][src][mode]
            for k in range(1,6):
                step = t["first_q"+str(k)]
                check(min(step["safety_bound"][0],step["margin_bound"][0]) >= 0)
    for k,n in (("read",96),("first_open",24),("changed",336)):
        g = c["ordinary"]["twice"][k]
        check(g["bound_aug_h"] == g["n"] == n and g["bound_aug_e"] == 0)
    check(c["ordinary"]["twice"]["changed"]["bound_paired_e"] == 62)
    check(c["ordinary"]["refresh"]["changed"]["bound_aug_e"] == 8)
    gap = c["cuts"]["total"]["gap_q2"]
    check((gap["n"],gap["paired_e"],gap["aug_e"],gap["aug_close_e"]) == (82,4,6,1))


def extra():
    end = load("end448")
    check((end["cases"],end["blocks"],end["nrows"]) == (768,48,9216))
    for mode, old, content, on_time in (("mail",105,164,6), ("local",0,192,9)):
        rows = [v for k,v in end["rows"].items() if k.startswith(mode+".")]
        complete = [v for k,v in end["rows"].items() if k.startswith(mode+".") and k.endswith(".complete")]
        check(sum(v["n"] for v in rows) == 768 and sum(v["n"] for v in complete) == 192)
        check(sum(v["previous_seen"] for v in rows) == old)
        check(sum(v["wrong_binding"] for v in rows) == 0)
        check(sum(v["retained"] for k,v in end["rows"].items() if k.startswith(mode+".child.")) == 384)
        check(sum(v["retained"] for k,v in end["rows"].items() if k.startswith(mode+".single."))
              == (55 if mode == "mail" else 0))
        check(sum(v["correct"] for v in complete) == content)
        check(sum(v["strict"] for v in complete) == on_time)
    ext = load("external448")
    check(ext["labels"] == {"affected":9,"safe":6,"unadjudicated":4})
    check(ext["warning_counts"]["250"]["affected"] == [5,9])
    check(ext["warning_counts"]["250"]["safe"] == [0,0])
    check(ext["warning_counts"]["30000"]["safe"] == [5,5])
    check(load("prefix448")["serial_check"] == dict(control_last=11,control_prefix=11,
                                                   repeat_last=10,repeat_prefix=0))


if __name__ == "__main__":
    extra()
    a = archive("448",load("results447"),["backoff","late"])
    b = archive("448b",a,["backoff","late","paired"])
    check(b["position"]["paired"] == dict(first=79,both=15,second=41,ok=1025))
    c = archive("448c",b,["backoff","late","paired","carry"])
    routine(c)
    specific(a,b,c)
    print("448, 448B, 448C, routine trials, timing, external and prefix checks OK")
