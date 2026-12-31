"""Audit the sealed aggregate. No archive or individual timing records required."""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE / (name+".json")).read_text("utf8"))


def need(test):
    if not test:
        raise ValueError("inconsistent observation, count, or pairing")


def verify(doc, seal):
    need(doc["seal"] == seal and seal["blocks"] == len(doc["blocks"]) == 16)
    need(seal["calibration"] == read("seal369")["tables"])
    need({(b["pace"],b["dwell"],b["level"]) for b in doc["blocks"]} ==
         set(product((0,1),(0,1),(1,2,3,5))))
    rows = defaultdict(lambda:defaultdict(Counter))
    for block in doc["blocks"]:
        p,d=block["pace"],block["dwell"]
        for key,x in block["counts"].items():
            for tag in ("all", "pace"+str(p), "dwell"+str(d), f"cell{p}{d}"):
                rows[tag][key].update(x)
    need(rows==doc["totals"])
    for raw in [b["counts"] for b in doc["blocks"]]+list(doc["totals"].values()):
        table = defaultdict(Counter,{k:Counter(v) for k,v in raw.items()})
        for row in table.values():
            need(all(type(v) is int and v>=0 for v in row.values()))
        for arm in ("guarded","guarded_loss","direct","middle","bounds","bounds_loss","with_q0"):
            def entry(tag):
                return table[arm+"/"+tag]
            total = entry("all")
            need(sum((entry("q"+str(q)) for q in range(6)), Counter()) == total)
            need(sum((entry(k) for k in ("first","repeat","unseen")), Counter())==entry("q2"))
            for q in range(6):
                v = entry("q"+str(q))
                need(v["n"]==table["guarded/q"+str(q)]["n"])
                need(v["strict"]<=min(v["absolute"],v["relative"])<=v["own"])
                need(v["own"]<=min(v["possible"],v["exact"]))
                need(v["strict"]<=v["possible_strict"]<=v["common"]<=v["n"])
                need(v["early"]<=v["n"]-v["missing"])
                need(v["excluded"]+v["exact"]+v["missing"]<=v["n"])
            if arm.startswith("guarded"):
                continue
            base = "guarded_loss" if arm.endswith("_loss") else "guarded"
            delta = table["change/"+arm]
            need(delta["gained"]-delta["lost"]==total["strict"]-table[base+"/all"]["strict"])
            need(delta["added_exclusion"]-delta["removed_exclusion"]==
                 total["excluded"]-table[base+"/all"]["excluded"])
            if arm=="with_q0":
                need(total["early"]==table["bounds/all"]["early"])
                continue
            out=table["issued/"+arm]
            need(out["right"]+out["wrong"]==out["n"]==out["twin_excluded"])
            need(out["q1_intervals"]<=out["premature"]<=out["wrong"])
            need(out["q1_intervals"]<=entry("q1")["n"])
            need(out["routine"]<=table["opportunities/routine"]["n"])
        need(table["release/only"]["delivered"]<=table["release/only"]["n"]==
             table["guarded/q0"]["n"])
        s=table["sensitivity/assumed_increase"]
        need(s["double"]<=s["quarter"]<=s["ten"]<=s["n"]==table["issued/bounds"]["n"])
        need(table["issued/bounds"]["cold"]==0)
    print("verified",len(doc["blocks"]),"paired runs and",len(rows),"pooled tables")


if __name__=="__main__":
    verify(read("results394"),read("seal394r"))
