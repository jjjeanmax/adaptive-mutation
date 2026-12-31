"""Cross-check cohorts and sufficient statistics. No external records fetched."""
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture381 import check, PAIRS, BEFORE, LABELS, Evidence
from celer381 import first, exact, KEY
from iam_bound381 import bounds


def load(key):
    return json.loads((HERE/(key+".json")).read_bytes())


def table_counts(table):
    for t,rows in table.items():
        check(len({sum(seq) for seq in rows.values() if type(seq)==list and len(seq)==3})==1,
              f"{t} changed denominator")


def run():
    base = load("results381")
    b1,b2 = load("results381b_first"),load("results381b_other")["results"]
    c1,c2 = load("results381c_first"),load("results381c_other")
    check(base["order"]==list(LABELS),"wrong ordering")
    sizes = {t:m["observers"] for t,m in base["metadata"].items()}
    check([sizes[k] for a in PAIRS for k in a]==[269,363,268,349],"incident windows")
    check(set(b1)==set(b2)==set(base["variants"])=={"first_day","full",*map(str,range(8))},
          "loss variants")
    for mode,group in base["variants"].items():
        table_counts(group["cases"])
        table_counts(b1[mode]["tables"])
        table_counts(b2[mode]["windows"])
        for t,rows in group["cases"].items():
            check(sum(rows["edge"])==sizes[t] and b1[mode]["tables"][t]["edge"]==rows["edge"],
                  "inconsistent projection")
            before,after=rows["edge"],b1[mode]["tables"][t]["vote"]
            check(before[1]==after[1] and before[0]>=after[0], "vote added a positive")
        for (a,b),m,r in zip(PAIRS,group["pairs"],b1[mode]["paired"],strict=True):
            check(m["both"]==m["equal"]==r["equal"] and
                  m["union"]+m["both"]==sizes[a]+sizes[b],"changed pairs")
            for rule in Evidence._fields:
                check(sum(map(sum,m[rule]))==m["equal"],"pair matrix incomplete")
            check(m["edge"][0][1]==r["edge"] and r["edge"]>=r["vote"],"changed paired baseline")
        for width in (2,3):
            s = c1[f"{width}/0/{mode}"]
            table_counts(s["views"])
            for p,r in zip(s["paired"],group["pairs"],strict=True):
                check(p["equal"]==r["equal"] and p["union"]==r["union"],"primary cohort")
            for mask in (0,1):
                sc = c2[f"{width}/{mask}/{mode}"]
                table_counts(sc["views"])
                for rule,values in sc["segment"].items():
                    check(sum(values)==148 and sum(sc["prior_view"][rule])==
                          sum(sc["changed"][rule])==125,"secondary cohort")
                    check([v+w for v,w in zip(values,sc["rest"][rule],strict=True)]==
                          sc["views"]["111820"][rule],"secondary partition")
                    check(sc["correct_pair"][rule]<=min(sc["changed"][rule][0],
                          sc["prior_view"][rule][1]), "overstated joint result")
    cel=load("celer381")
    check(len(cel["archive"])==12 and not any(m["extra"] for m in cel["archive"].values()),
          "archived updates")
    for key,v in cel["all"].items():
        rows = [r[key] for r in cel["per_site"].values()]
        if type(v) is int:
            check(v==sum(rows),"site total")
        else:
            check(v==[[sum(r[i][j] for r in rows) for j in range(3)] for i in range(2)],
                  "endpoint/edge totals")
    check(first([(1,0,(1,2)),(1,0,(2,3)),(5,0,(1,2))])[0] is None,"ties")
    check(exact(KEY,False) and exact(bytes(4)+KEY,True) and not exact(bytes([32])+KEY,False),
          "historical prefix test")
    check(bounds(load("external168"),load("results375"))["earlier_actor_sid_channel_min"]
          ==209394,"history bound")
    print("verified 10 historical variants, two role reversals, a technical incident and 12 archives")


if __name__=="__main__":
    run()
