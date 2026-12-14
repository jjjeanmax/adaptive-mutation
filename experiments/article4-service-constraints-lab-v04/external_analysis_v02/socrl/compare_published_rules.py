#!/usr/bin/env python3
"""Passive disagreement count for two published state-to-action mappings."""
import argparse
import csv
import json
from pathlib import Path
from analyze_socrl_passive import pi


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("data_root",type=Path)
    ap.add_argument("output",type=Path)
    a=ap.parse_args()
    a.output.mkdir(parents=True,exist_ok=True)
    result=[]
    for p in sorted(a.data_root.glob("*/transitions.csv")):
        with p.open(encoding="utf-8",newline="") as f:
            rows=list(csv.DictReader(f))
        meta=json.loads(p.with_name("meta.json").read_text())
        first=[r for r in rows if int(r["step"])==0]
        dif=[r for r in rows if pi(r,"rule")!=pi(r,"rule_overlap")]
        result.append({"run":p.parent.name,"scenario":meta["scenario"],"behavior":meta["behavior"],"rows":len(rows),"disagreements":len(dif),"first_rows":len(first),"first_disagreements":sum(int(r["step"])==0 for r in dif),"first_overlap_ge_0_3":sum(float(r["s_benign_overlap"])>=.3 for r in first)})
    with (a.output/"published_rule_disagreement.csv").open("w",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(result[0]),lineterminator="\n");w.writeheader();w.writerows(result)
    summary={"rules":"rule and rule_overlap from SOC-RL-review/code/run_scenarios.py policy_action", "rows":sum(r["rows"] for r in result),"disagreements":sum(r["disagreements"] for r in result),"first_rows":sum(r["first_rows"] for r in result),"first_disagreements":sum(r["first_disagreements"] for r in result),"uniform_first_rows":sum(r["first_rows"] for r in result if r["behavior"]=="uniform"),"uniform_first_disagreements":sum(r["first_disagreements"] for r in result if r["behavior"]=="uniform"),"note":"Disagreement on logged states only. Does not determine state distributions under either target policy or establish effectiveness.","runs":result}
    (a.output/"published_rule_disagreement.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2)+"\n")
    print(json.dumps({k:v for k,v in summary.items() if k!="runs"},ensure_ascii=False))


if __name__=="__main__":
    main()
