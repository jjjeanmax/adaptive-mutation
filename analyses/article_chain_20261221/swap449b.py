"""Evaluate compact order models on the same position-matched stress as 449."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture449b import fit_control, frames, MODES, ordered, require, load
from swap449 import experiment


def observer(model,events):
    feed = list(ordered(frames,events))
    clear = [pos==0 or events[pos-1][0] is None
             for pos,(op,_,_) in enumerate(events) if op is not None]
    model.prepare(feed)
    yield from model.issue(feed,clear)


def compare_controls(results,ctrl):
    for k in ("columns","versus","swapped","cases"):
        require(results[k] == ctrl[k])
    for key,table in ctrl["tables"].items():
        for col,row in table.items():
            if col.split("/")[0] in MODES[:3]:
                require(results["tables"][key][col] == row)


if __name__=="__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"]))
    model = fit_control()
    results = experiment(lambda events: observer(model,events), MODES)
    compare_controls(results,load("swap449.json"))
    target = HERE/"swap449b.json"
    if sys.argv[1:]==["--collect"]:
        with target.open("x",encoding="utf-8",newline="\n") as f:
            json.dump(results,f,sort_keys=True,indent=1)
            f.write("\n")
    require(results == json.loads(target.read_text(encoding="utf-8")))
    print(results["observations"],results["swapped"])
    for mode,t in results["tables"].items():
        print(mode,t["compact/bound/scenario"],t["compact/bound/first"])
