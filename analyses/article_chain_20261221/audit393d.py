"""Cross-check GUIDE case partitions and independent identities on aggregate counts."""
import json
from math import isclose
from pathlib import Path


def load(name):
    return json.loads((Path(__file__).parent / (name+".json")).read_text("utf-8"))


def require(test, name):
    if not test:
        raise ValueError(name)


def verify_split(s, a):
    require(a["primary_overlap"] == dict(organizations=0, alerts=0, cases=0), "held overlap")
    c = s["inputs"]
    for first, second in [("train","fit"), ("test","test")]:
        v, w = c[first], a[second]
        for k, other in [("rows","rows"), ("incidents","cases"), ("alerts","distinct_alert_keys"),
                         ("organizations","organizations"), ("first_rows","first_rows"),
                         ("first_alerts","first_case_alerts"), ("first_ties","tied_first_cases"),
                         ("multi_time","alert_keys_multiple_times"),
                         ("multi_case","multi_incident_alert_keys"), ("ambiguous_cases","multi_incident_cases"),
                         ("category_unknown","first_unknown_category"), ("detector_unknown","first_unknown_detector")]:
            require(v[k] == w[other], (first, k))
    for k in ("alerts", "cases"):
        require(c["original_intersection"][k] == a["all_overlap"][k], k)
    require(a["familiar_loss"]["either"] == c["evaluation_intersection"]["excluded_cases"], "overlap")
    for k,m in (("held","primary"), ("seen","familiar_clean")):
        for i,j in (("n","cases"), ("organizations","organizations"), ("tied","tied_first_cases"),
                    ("single","single_alert_cases")):
            require(c[k][i] == a[m][j], (k,i))
    require(c["held"]["shared"] == a["primary"]["multi_incident_cases"], "shared")
    require(c["test"]["incidents"] == sum(a[m]["cases"] for m in ("primary","familiar","new_other")),
            "test population")


def verify_results(s, a, r):
    verified = 0
    for group, target in [("held","primary"), ("known","familiar_clean"), ("other_new","new_other")]:
        require(r[group]["total"] == a[target]["cases"], group)
    require(r["held_no_shared"]["total"] == a["primary"]["cases"]-a["primary"]["multi_incident_cases"],"shared")
    require(r["held_single"]["total"] == a["primary"]["single_alert_cases"], "single")
    require(r["held_ties"]["total"] == a["primary"]["tied_first_cases"],"ties")
    for g,v in r.items():
        if not isinstance(v,dict) or "n" not in v:
            continue
        n = v["n"]
        require(n + v["no_unique_grade"] == v["total"], g)
        if not n:
            continue
        require(sum(v["grades"]) == n and set(v["scores"]) == set(s["methods"]), g)
        require(v["scores"]["pair"] == v["scores"]["known_loss"], "fallback")
        for model,x in v["scores"].items():
            cert, cm = x["confident"], x["confusion"]
            require(list(map(sum, cert)) == list(map(sum, cm)) == v["grades"], (g,model))
            hits = [cert[0][0],cert[1][2],cert[2][2]]
            misses = [cert[0][2],cert[1][0],cert[2][0]]
            passed = all(ng and h >= (4*ng+4)//5 and e <= ng//20
                         for ng,h,e in zip(v["grades"],hits,misses))
            require(passed == x["passes"], "rate decision")
            require(sum(cm[i][i] for i in range(3)) == x["forced_right"], "diagonal")
            f = sum(2*cm[i][i]/max(1,sum(cm[i])+sum(row[i] for row in cm)) for i in range(3))/3
            require(isclose(f, x["macro_f1"],abs_tol=1e-12),"macro-F1")
            if g == "held":
                bins = x["tp_calibration"]
                require(sum(b[0] for b in bins)==n and sum(b[2] for b in bins)==v["grades"][0],"bins")
                ece = sum(abs(k*prob-y) for k,prob,y in bins if k)/n
                require(isclose(ece,x["ece_tp"],abs_tol=1e-12),"ece")
            verified += 1
    for b in ("n","total","no_unique_grade"):
        require(r["known"][b] + r["other_new"][b] == r["rest"][b], b)
    for k in ("pair","full","org_pair","org_full"):
        require(r["ambiguity"][k]["disjoint_pairs"] <= min(r["ambiguity"][k]["counts"]), k)
    print("verified model tables",verified)


if __name__ == "__main__":
    seal, audit = load("seal393d"), load("split393d")
    verify_split(seal,audit)
    print("partitions verified")
    if Path(__file__).with_name("results393d.json").exists():
        verify_results(seal,audit,load("results393d"))
