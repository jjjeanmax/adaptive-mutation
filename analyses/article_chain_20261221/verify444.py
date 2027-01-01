"""Check the published summaries of 444–444D locally without a network or raw GUIDE."""
import json
from pathlib import Path
from math import isclose

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE / (name + ".json")).read_bytes())


def check(ok, *where):
    if not ok:
        raise ValueError(where)


def local():
    report = read("results444")
    check(report["seal"] == read("seal444"), "local seal")
    checks = report["checks"]
    check(checks["runs"] == 3456 and checks["long_observed"] == checks["long_planned"] == 1728)
    for name, rows in report["by_mode"].items():
        embedded = name == "attached"
        check(checks[name+"_same"] == 192 and not checks[name+"_both"], name)
        for key in rows["all"]:
            check(sum(rows[a][key] for a in ("routine", "restart", "inventory")) == rows["all"][key], name, key)
        a = rows["all"]
        check(a["by_250"] == a["n"] == 576 and a["receipt"] == 384*embedded)
        check((a["h"], a["e"], a["correct_from_return"]) ==
              ((288,96,144) if embedded else (264,72,132)))
        check((a["full_h"], a["full_e"]) == (336,144))
        check(rows["restart"]["receipt"] == 0 and rows["restart"]["h"] == 192)
        check(rows["routine"]["e"] == 24*embedded and rows["inventory"]["h"] == 24*embedded)


def external():
    seal, report = read("seal444b"), read("results444b")
    primary = report["held"]
    check(seal["blocks"] == primary["n"] == 46650 and primary["organizations"] == 889)
    check(seal["fitted"] == [599327,429359] and primary["grades"] == [11300,19293,16057])
    check(not report["improved"])
    for group in ("held","delay","loss","clean_fit_clean_test"):
        result = report[group]
        models = result["scores"]
        check(set(models) == set(seal["methods"]))
        for key, scores in models.items():
            for matrix in ("confusion", "confident"):
                check([sum(r) for r in scores[matrix]] == result["grades"], group,key,matrix)
            check(sum(scores["confusion"][i][i] for i in range(3)) == scores["forced_right"])
            bins = scores["tp_calibration"]
            check(sum(n for n,_,_ in bins) == result["n"])
            check(isclose(sum(abs(n*p-y) for n,p,y in bins if n)/result["n"],scores["ece_tp"],abs_tol=1e-10))
        for pair, delta in result["diffs"].items():
            left, right = pair.split("-")
            check(sum(delta["won_tied_lost"]) == result["organizations"])
            check(isclose(delta["mean"], models[left]["org_brier3"]-models[right]["org_brier3"],abs_tol=1e-11))
    delta = primary["diffs"]["hierarchy-bounded"]
    check(delta["ci"][0] < 0 < delta["ci"][1] and delta["won_tied_lost"] == [581,0,308])
    pairs = primary["matches"]["org_account_full"]
    scores = pairs["methods"]["hierarchy"]
    check(pairs["disjoint_pairs"] == 338 and (scores["correct"],scores["reverse"],scores["tie"]) == (92,123,123))
    check(scores["both_correct_confident"] == 0)


def archives():
    c, d = read("results444c"), read("results444d")
    for letter, report in (("c",c),("d",d)):
        seal = read("seal444"+letter)
        check(report["seal"] == seal and seal["checks"]["missing"] == 2320, letter)
        groups = report["groups"]
        for src, views in groups.items():
            for view, rows in views.items():
                for label,row in rows.items():
                    n = row["n"]
                    ref = c["groups"][src][view][label]
                    check(n == ref["n"] and len(row["h"]) == len(seal["methods"]))
                    for metric in ("h","e"):
                        check(row[metric][:2] == ref[metric][:2])
                    if src == "total":
                        parts = [groups[s][view][label] for s in ("r04","r05","r06") if label in groups[s][view]]
                        check(n == sum(p["n"] for p in parts))
                        for metric in ("h","e"):
                            check(row[metric] == list(map(sum,zip(*(p[metric] for p in parts),strict=True))))
                    for h,e,passed in zip(row["h"],row["e"],row["passes"],strict=True):
                        check(0 <= h <= n-e <= n and passed == (5*h >= 4*n and 20*e <= n), src,view,label)
                for key, prefix in (("all","q"),("gap","gap_q"),("switch","to_q")):
                    phases = [rows[prefix+str(i)] for i in range(6) if prefix+str(i) in rows]
                    check(sum(p["n"] for p in phases) == rows[key]["n"])
                    for metric in ("h","e"):
                        check(rows[key][metric] == list(map(sum,zip(*(p[metric] for p in phases),strict=True))))
    cut = d["seal"]["methods"].index("cut")
    for view,h,e,q2 in (("full",6026,22,4),("all_hidden",5950,38,15)):
        rows = d["groups"]["total"][view]
        check((rows["all"]["n"],rows["gap"]["n"]) == (202466,6227))
        check((rows["gap"]["h"][cut],rows["gap"]["e"][cut]) == (h,e))
        check(rows["gap_q2"]["e"][cut] == q2)
        check(not d["groups"]["r06"][view]["gap_q2"]["passes"][cut])


if __name__ == "__main__":
    local()
    external()
    archives()
    print("444 A-D aggregate checks passed")
