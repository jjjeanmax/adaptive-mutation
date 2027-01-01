"""Aggregate-only audit of 449/449B. No fitting, primary inputs or experiments."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify448 import SOURCES, archive, check, load, routine

CONTROLS = ("paired","carry","aug_carry")
SCHEDULES = {"observed","swap","fast0","fast1","serial0","serial1","overlap","reverse"}
REFERENCES = {"serial1":"serial0","reverse":"overlap"}
COLUMNS = ["n","h","e","changed","lost","gained","new_exclusions"]
PINS = {
    "449":"7c65e99f247b76560145baf280cc3bf20ee04a162f5869f7296a26b05ee4d331",
    "449b":"a5e6991867cfef0afaf298fb1dd76bcda604db3e8118623b34e16c15fafd409a",
}
Q = tuple("q"+str(i) for i in range(6))
FIRST = tuple("first_"+k for k in Q)


def archive_checks(tag,base):
    controls = ["backoff","late",*CONTROLS]
    d = archive(tag,base,controls)
    routine(d)
    check(d["seal"]["methods"][:5] == controls)
    check(set(d["position"]) == set(d["seal"]["methods"][2:]))
    for variant,rows in d["ordinary"].items():
        check(set(rows) == {"first_open","changed","read","other"})
        for key,row in rows.items():
            previous = base["ordinary"][variant][key]
            check(row["n"] == previous["n"])
            for m in CONTROLS:
                for bind in ("bound","union"):
                    for metric in ("h","e"):
                        field = "_".join((bind,m,metric))
                        check(row[field] == previous[field],tag,variant,key,field)
    for src in (*SOURCES,"total"):
        for m,cells in d["archive"][src].items():
            for field in Q+FIRST:
                check(cells[field]["n"] == base["archive"][src]["paired"][field]["n"])
            check(sum(cells[k]["n"][0] for k in Q) == cells["all"]["n"][0])
            for k,row in cells.items():
                for end in (0,1):
                    for prefix in ("","miss_"):
                        check(row[prefix+"union"][end] <= row[prefix+"bound"][end],tag,src,m,k)
    return d


def denominators():
    # Earlier matched records, independent of the two models under audit.
    prior = load("results366c")["rows"]
    n = {k:prior["paired/observed/strict/"+k][0] for k in (*Q,"all","routine")}
    n["first"] = prior["paired/observed/strict/transition"][0]
    n["scenario"] = sum(prior["paired/observed/strict/"+k][0] for k in ("preparation","incident"))
    for q in Q:
        n["first_"+q] = prior["paired/observed/strict/into_"+q][0]
    check(n["all"] == 25134 and n["scenario"] == 9771 and n["first"] == 425)
    return n


def changed(row,baseline,location):
    check(len(row)==len(COLUMNS) and all(type(x) is int and x>=0 for x in row),location)
    n,h,e,d,l,g,a = row
    n0,h0,e0 = baseline[:3]
    check(n == n0 and h+e <= n and d <= n,location)
    check(h == h0-l+g and l<=h0 and g<=h and l+g<=d,location)
    removed = e0+a-e
    check(0<=removed<=e0 and a<=e and a+removed<=d,location)
    # A hit is an exact singleton. It cannot change and stay a hit.
    check(d <= n-(h0-l),location)


def swap_checks(tag,archive_doc,previous=None):
    s = load("swap"+tag)
    # Pins detect inconsistent exports, not independent prediction reconstruction.
    check(s["observations"] == PINS[tag])
    check(s["models"] == archive_doc["seal"]["methods"][2:])
    check(s["versus"] == REFERENCES and s["columns"] == COLUMNS)
    check((s["cases"],s["swapped"]) == (30,12744))
    check(set(s["tables"]) == SCHEDULES)
    n = denominators()
    fields = {m+"/"+side+"/"+k for m in s["models"] for side in ("bound","union") for k in n}
    for schedule,table in s["tables"].items():
        base = s["tables"][REFERENCES.get(schedule,"observed")]
        check(table.keys()==fields,tag,schedule)
        for key,row in table.items():
            m,side,k = key.split("/")
            where = (tag,schedule,key)
            check(row[0] == n[k],where)
            changed(row,base[key],where)
            if schedule=="observed":
                check(row[3:]==[0]*4,where)
            if previous and m in CONTROLS:
                check(row==previous["tables"][schedule][key],where)
            if side=="union":
                bound = table[m+"/bound/"+k]
                check(row[1]<=bound[1] and row[2]<=bound[2],where)
            if k.startswith("first_"):
                group = table[m+"/"+side+"/"+k[6:]]
                check(all(x<=y for x,y in zip(row,group,strict=True)),where)
        for m in s["models"]:
            for side in ("bound","union"):
                p = m+"/"+side+"/"
                for overall,parts in (("all",Q),("first",FIRST),("all",("routine","scenario"))):
                    check([sum(table[p+k][i] for k in parts) for i in range(len(COLUMNS))]
                          == table[p+overall],tag,schedule,p,overall)
    return s


def passes(row):
    n,h,e = row[:3]
    return n>0 and 5*h>=4*n and 20*e<=n


if __name__=="__main__":
    old = load("results448c")
    previous = None
    for tag in ("449","449b"):
        doc = archive_checks(tag,old)
        stress = swap_checks(tag,doc,previous)
        previous = stress
        for side in ("bound","union"):
            complete = [(m,k) for k,t in stress["tables"].items() for m in stress["models"]
                        if all(passes(t[m+"/"+side+"/"+a]) for a in FIRST)]
            print(tag,side,"schedules meeting 80/5 by all six visible changes",complete)
        print(tag,"archive, ordinary trials, eight schedules and controls OK")
    print("Arithmetic only. No raw-data replay, time or external incident validation.")
